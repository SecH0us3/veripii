//! Parquet files: every row of every row group, read with the `parquet` crate
//! (record API, no Arrow).
//!
//! Page headers are read first, so the unpacked size is known and limited
//! before the library decompresses anything.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use parquet::basic::{Compression, ConvertedType, LogicalType, Type as PhysicalType};
use parquet::file::metadata::RowGroupMetaData;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::{Field, Row};
use parquet::schema::types::{Type, TypePtr};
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
/// Leaf columns read at once: the library keeps buffers for each (about
/// 16 KB), so 60,000 columns of one row took 1 GB.
const SLICE_LEAVES: usize = 1_000;
/// A single top-level column with more leaves than this is not read.
const MAX_FIELD_LEAVES: usize = 10_000;
/// Largest footer handed to the library, which takes several times its size.
const MAX_FOOTER_BYTES: usize = 64 * 1024 * 1024;

/// Reads just enough of Thrift's compact protocol to find page sizes.
struct Thrift<'a> {
    bytes: &'a [u8],
    at: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct PageInfo {
    unpacked: u64,
    packed: u64,
    /// Uncompressed prefix bytes (V2 repetition + definition levels) before compressed data.
    uncompressed_prefix: u64,
    is_compressed: bool,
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
                delta => id.checked_add(i64::from(delta)).ok_or("corrupt")?,
            };
            if !field(self, id, kind)? {
                self.skip(kind, depth, true)?;
            }
        }
    }

    /// Unpacked and packed size (and V2 level-prefix metadata) of the page whose header starts here.
    fn page_header(&mut self) -> Result<PageInfo, Reason> {
        let mut page_type: Option<i64> = None;
        let (mut unpacked, mut packed) = (None, None);
        let mut v2_prefix: u64 = 0;
        let mut v2_compressed: bool = true;
        self.fields(0, |t, id, kind| {
            Ok(match (id, kind) {
                (1, 5) => {
                    page_type = Some(t.zigzag()?);
                    true
                }
                (2, 5) => {
                    unpacked = Some(t.zigzag()?);
                    true
                }
                (3, 5) => {
                    packed = Some(t.zigzag()?);
                    true
                }
                // DataPageHeaderV2: fields 5 (definition_levels_byte_length),
                // 6 (repetition_levels_byte_length), and 7 (is_compressed, default true).
                (8, 12) => {
                    let (mut def_len, mut rep_len) = (0i64, 0i64);
                    t.fields(1, |t, id, kind| {
                        Ok(match (id, kind) {
                            (5, 5) => {
                                def_len = t.zigzag()?;
                                true
                            }
                            (6, 5) => {
                                rep_len = t.zigzag()?;
                                true
                            }
                            (7, 1) => {
                                v2_compressed = true;
                                true
                            }
                            (7, 2) => {
                                v2_compressed = false;
                                true
                            }
                            _ => false,
                        })
                    })?;
                    if def_len < 0 || rep_len < 0 {
                        return Err("corrupt");
                    }
                    v2_prefix = (def_len as u64).saturating_add(rep_len as u64);
                    true
                }
                _ => false,
            })
        })?;
        match (unpacked, packed) {
            (Some(u), Some(p)) if u >= 0 && p >= 0 => {
                let is_v2 = page_type == Some(3);
                Ok(PageInfo {
                    unpacked: u as u64,
                    packed: p as u64,
                    uncompressed_prefix: if is_v2 { v2_prefix } else { 0 },
                    is_compressed: !is_v2 || v2_compressed,
                })
            }
            _ => Err("corrupt"),
        }
    }
}

/// Reads the footer before the library does: its size, whether the columns
/// are encrypted, and how deep the schema nests.
fn check_footer(bytes: &[u8]) -> Result<(), Reason> {
    let end = bytes.len() - 8;
    let length = u32::from_le_bytes([bytes[end], bytes[end + 1], bytes[end + 2], bytes[end + 3]]);
    let length = usize::try_from(length).map_err(|_| "corrupt")?;
    if length > MAX_FOOTER_BYTES {
        return Err("limit_size");
    }
    let start = end.checked_sub(length).ok_or("corrupt")?;
    let mut reader = Thrift {
        bytes: &bytes[start..end],
        at: 0,
    };
    let mut children: Vec<i64> = Vec::new();
    let mut deepest = 0;
    let mut encrypted = false;
    reader.fields(0, |t, id, kind| {
        // Field 8: how columns are encrypted, with the footer itself in plain text.
        encrypted |= id == 8;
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
    if encrypted {
        return Err("encrypted");
    }
    Ok(())
}

/// Unpacked size of the pages of a row group, from their headers. Fails when
/// a page would unpack beyond the compression ratio or the total beyond `allowed`.
/// On error, also returns the work already spent (declared sizes of probed pages)
/// so repeated failing row groups cannot bypass the unpacked byte budget.
fn unpacked_size(
    bytes: &[u8],
    group: &RowGroupMetaData,
    allowed: u64,
) -> Result<u64, (Reason, u64)> {
    let mut total = 0u64;
    let fail = |reason: Reason, total: u64| (reason, total.max(PAGE_COST));
    for column in group.columns() {
        let (start, length) = column.byte_range();
        let end = start
            .checked_add(length)
            .ok_or_else(|| fail("corrupt", total))?;
        let chunk = usize::try_from(start)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(start, end)| bytes.get(start..end))
            .ok_or_else(|| fail("corrupt", total))?;
        let mut reader = Thrift {
            bytes: chunk,
            at: 0,
        };
        while reader.at < chunk.len() {
            let info = reader.page_header().map_err(|r| fail(r, total))?;
            if info.unpacked > info.packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES) {
                return Err(fail("limit_ratio", total));
            }
            total = total.saturating_add(info.unpacked.max(PAGE_COST));
            if total > allowed {
                return Err(("limit_size", total));
            }
            let payload_start = reader.at;
            reader.advance(info.packed).map_err(|r| fail(r, total))?;
            // `parquet`'s GZipCodec, BrotliCodec, and LZ4Codec (fallback for
            // Compression::LZ4) ignore `uncompressed_page_size` and decompress
            // unboundedly; verify the real unpacked size first with a bounded
            // streaming read.
            if info.is_compressed {
                let payload = &chunk[payload_start..reader.at];
                let prefix = usize::try_from(info.uncompressed_prefix)
                    .map_err(|_| fail("corrupt", total))?;
                let compressed = payload
                    .get(prefix..)
                    .ok_or_else(|| fail("corrupt", total))?;
                let expected = info
                    .unpacked
                    .checked_sub(info.uncompressed_prefix)
                    .ok_or_else(|| fail("corrupt", total))?;
                if !compressed.is_empty() {
                    #[allow(deprecated)]
                    match column.compression() {
                        Compression::GZIP(_) => {
                            let mut decoder =
                                flate2::read::MultiGzDecoder::new(compressed).take(expected + 1);
                            let actual = std::io::copy(&mut decoder, &mut std::io::sink())
                                .map_err(|_| fail("corrupt", total))?;
                            if actual > expected {
                                return Err(fail("limit_ratio", total));
                            }
                        }
                        Compression::BROTLI(_) => {
                            let mut decoder =
                                brotli::Decompressor::new(compressed, 4096).take(expected + 1);
                            let actual = std::io::copy(&mut decoder, &mut std::io::sink())
                                .map_err(|_| fail("corrupt", total))?;
                            if actual > expected {
                                return Err(fail("limit_ratio", total));
                            }
                        }
                        Compression::LZ4 => {
                            // LZ4HadoopCodec tries Hadoop framing first (bounded), then
                            // falls back to unbounded LZ4 frame decoding (LZ4Codec).
                            // Probe with a bounded FrameDecoder; non-frame payloads
                            // (valid Hadoop/LZ4_RAW) fail immediately on the magic bytes
                            // and are handled by the bounded decoders.
                            let mut decoder =
                                lz4_flex::frame::FrameDecoder::new(compressed).take(expected + 1);
                            if let Ok(actual) = std::io::copy(&mut decoder, &mut std::io::sink())
                                && actual > expected
                            {
                                return Err(fail("limit_ratio", total));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(total)
}

/// Columns read together, under their own address when a file has more.
struct Slice {
    projection: Type,
    address: PathBuf,
    header: String,
    /// Top-level columns holding UUIDs, written in their usual form.
    uuid: Vec<bool>,
    text: Zeroizing<String>,
    first_line: u32,
    line: u32,
}

fn leaves(field: &Type) -> usize {
    if field.is_primitive() {
        1
    } else {
        field.get_fields().iter().map(|f| leaves(f)).sum()
    }
}

/// The same field with text columns read as bytes: the library refuses a
/// whole column for one value that is not UTF-8, the bytes are decoded here.
fn text_as_bytes(field: &TypePtr) -> Result<TypePtr, Reason> {
    let info = field.get_basic_info();
    let built = if field.is_primitive() {
        let text = matches!(
            info.converted_type(),
            ConvertedType::UTF8 | ConvertedType::ENUM | ConvertedType::JSON
        );
        if !text || field.get_physical_type() != PhysicalType::BYTE_ARRAY {
            return Ok(field.clone());
        }
        Type::primitive_type_builder(info.name(), PhysicalType::BYTE_ARRAY)
            .with_repetition(info.repetition())
            .with_id(info.has_id().then(|| info.id()))
            .build()
    } else {
        let fields = field
            .get_fields()
            .iter()
            .map(text_as_bytes)
            .collect::<Result<Vec<_>, _>>()?;
        let mut group = Type::group_type_builder(info.name())
            .with_converted_type(info.converted_type())
            .with_logical_type(info.logical_type_ref().cloned())
            .with_id(info.has_id().then(|| info.id()))
            .with_fields(fields);
        if info.has_repetition() {
            group = group.with_repetition(info.repetition());
        }
        group.build()
    };
    built.map(Arc::new).map_err(|_| "corrupt")
}

/// Splits the top-level columns so that one read holds at most
/// `SLICE_LEAVES` leaf columns: the library keeps buffers for each.
fn slices(root: &Type, path: &Path) -> Result<Vec<Slice>, Reason> {
    let mut groups: Vec<Vec<(usize, TypePtr)>> = Vec::new();
    let mut count = 0;
    for (index, field) in root.get_fields().iter().enumerate() {
        let n = leaves(field);
        if n > MAX_FIELD_LEAVES {
            return Err("unsupported");
        }
        match groups.last_mut() {
            Some(group) if count + n <= SLICE_LEAVES => group.push((index, field.clone())),
            _ => {
                groups.push(vec![(index, field.clone())]);
                count = 0;
            }
        }
        count += n;
    }
    let several = groups.len() > 1;
    groups
        .into_iter()
        .map(|group| {
            let first = group.first().map_or(0, |(i, _)| i + 1);
            let last = group.last().map_or(0, |(i, _)| i + 1);
            let header = group
                .iter()
                .map(|(_, f)| f.name().replace(['\n', '\r', '\t'], " "))
                .collect::<Vec<_>>()
                .join("\t");
            let uuid = group
                .iter()
                .map(|(_, f)| f.get_basic_info().logical_type_ref() == Some(&LogicalType::Uuid))
                .collect();
            let fields = group
                .iter()
                .map(|(_, f)| text_as_bytes(f))
                .collect::<Result<Vec<_>, _>>()?;
            let projection = Type::group_type_builder(root.name())
                .with_fields(fields)
                .build()
                .map_err(|_| "corrupt")?;
            let name = if several {
                format!("rows, columns {first}-{last}")
            } else {
                "rows".to_string()
            };
            Ok(Slice {
                projection,
                address: join(path, &name),
                text: Zeroizing::new(format!("{header}\n")),
                header,
                uuid,
                first_line: 1,
                line: 1,
            })
        })
        .collect()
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
        check_footer(bytes)?;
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
        let reader = SerializedFileReader::new(data).map_err(|_| "corrupt")?;
        let mut slices = slices(
            reader
                .metadata()
                .file_metadata()
                .schema_descr()
                .root_schema(),
            path,
        )?;
        // Pages to unpack, counted apart from the text they give (as for SQLite).
        let mut unpack_left = self.bytes_left;
        let mut binary = Vec::new();
        let mut attachments = Vec::new();
        let mut attachment_bytes_left = self.bytes_left;
        let mut attachments_capped: Option<Reason> = None;
        let mut damaged = Vec::new();

        let mut read = || -> Result<(), Reason> {
            for (index, meta) in reader.metadata().row_groups().iter().enumerate() {
                // Sizes are checked before the library unpacks anything.
                match unpacked_size(bytes, meta, unpack_left) {
                    Ok(needed) => unpack_left -= needed,
                    Err((reason @ ("corrupt" | "limit_ratio"), spent)) => {
                        // Charge work already spent probing this row group so a
                        // footer with many row groups pointing at the same bomb
                        // page ends with `limit_size`, while a single bad row
                        // group still does not hide later ones.
                        unpack_left = unpack_left.saturating_sub(spent);
                        let rows = u32::try_from(meta.num_rows()).unwrap_or(u32::MAX);
                        for slice in &mut slices {
                            damaged.push((slice.address.clone(), reason));
                            self.flush(slice);
                            slice.line = slice.line.saturating_add(rows);
                            slice.first_line = slice.line.saturating_add(1);
                        }
                        if unpack_left == 0 {
                            return Err("limit_size");
                        }
                        continue;
                    }
                    Err((reason, _)) => return Err(reason),
                }
                let group = reader.get_row_group(index).map_err(|_| "corrupt")?;
                for slice in &mut slices {
                    let before = slice.line;
                    let mut slice_rows = || -> Result<(), Reason> {
                        let rows = group
                            .get_row_iter(Some(slice.projection.clone()))
                            .map_err(|_| "corrupt")?;
                        for row in rows {
                            let row = row.map_err(|_| "corrupt")?;
                            self.parquet_row(
                                slice,
                                &row,
                                &mut binary,
                                &mut attachments,
                                &mut attachment_bytes_left,
                                &mut attachments_capped,
                            )?;
                        }
                        Ok(())
                    };
                    match slice_rows() {
                        Ok(()) => {}
                        Err("corrupt") => {
                            // A bad value or page loses the rest of this row group
                            // only; later rows keep their line numbers.
                            damaged.push((slice.address.clone(), "corrupt"));
                            self.flush(slice);
                            let rows = u32::try_from(meta.num_rows()).unwrap_or(u32::MAX);
                            slice.line = before.saturating_add(rows);
                            slice.first_line = slice.line.saturating_add(1);
                        }
                        Err(reason) => return Err(reason),
                    }
                }
            }
            Ok(())
        };
        let walked = read();

        for slice in &mut slices {
            // Rows read before a limit or a damaged page are still scanned.
            self.flush(slice);
        }
        damaged.dedup();
        for (address, reason) in damaged {
            self.skip(&address, reason);
        }
        binary.dedup();
        for address in binary {
            self.skip(&address, "binary");
        }
        for (address, data) in attachments {
            if !self.open_attachment(path, address, data, depth) {
                break;
            }
        }
        if let Some(reason) = attachments_capped
            && !self.attachment_exhausted
        {
            if matches!(reason, "limit_size" | "limit_entries") {
                self.attachment_exhausted = true;
            }
            self.note_skipped(path, reason);
        }
        walked
    }

    /// Hands the rows collected so far to the scanner.
    fn flush(&mut self, slice: &mut Slice) {
        // The first piece starts with the column names; it needs a row as well.
        let has_rows = slice.first_line > 1 || slice.line > 1;
        if has_rows && !slice.text.is_empty() {
            let chunk = std::mem::take(&mut *slice.text);
            self.rows(
                slice.address.clone(),
                chunk,
                Some(&slice.header),
                slice.first_line,
            );
        }
        slice.text.clear();
    }

    /// Adds one row to its slice; hands the slice to the scanner when it is large.
    fn parquet_row(
        &mut self,
        slice: &mut Slice,
        row: &Row,
        binary: &mut Vec<PathBuf>,
        attachments: &mut Vec<(PathBuf, Zeroizing<Vec<u8>>)>,
        attachment_bytes_left: &mut u64,
        attachments_capped: &mut Option<Reason>,
    ) -> Result<(), Reason> {
        let start = slice.text.len();
        slice.line = slice.line.saturating_add(1);
        let line = slice.line;
        let max_attachments = self.attachment_entries_left;
        let attachment_already_exhausted = self.attachment_exhausted;
        for (index, (_, value)) in row.get_column_iter().enumerate() {
            if index > 0 {
                slice.text.push('\t');
            }
            if let (Some(true), Field::Bytes(b)) = (slice.uuid.get(index), value)
                && let Ok(raw) = <[u8; 16]>::try_from(b.data())
            {
                let _ = write!(slice.text, "{}", Uuid(raw));
                continue;
            }
            let mut blob = |raw: &[u8], text: &mut String| {
                if format_of(Path::new("value"), raw).is_some() {
                    if attachment_already_exhausted || attachments_capped.is_some() {
                        return;
                    }
                    if attachments.len() >= max_attachments {
                        *attachments_capped = Some("limit_entries");
                        return;
                    }
                    let Some(rem) = attachment_bytes_left.checked_sub(raw.len() as u64) else {
                        *attachments_capped = Some("limit_size");
                        return;
                    };
                    *attachment_bytes_left = rem;
                    let name = format!("row-{line}-column-{}", index + 1);
                    attachments.push((join(&slice.address, &name), Zeroizing::new(raw.to_vec())));
                } else if raw.contains(&0) {
                    if binary.last() != Some(&slice.address) {
                        binary.push(slice.address.clone());
                    }
                } else {
                    push_line(
                        text,
                        &Zeroizing::new(String::from_utf8_lossy(raw).into_owned()),
                    );
                }
            };
            write_value(&mut slice.text, value, &mut blob, 0);
        }
        slice.text.push('\n');
        self.charge((slice.text.len() - start).max(ROW_COST))?;
        if slice.text.len() >= CHUNK_BYTES {
            self.flush(slice);
            slice.first_line = line.saturating_add(1);
        }
        Ok(())
    }
}

/// A UUID in its usual form: `8-4-4-4-12` hexadecimal digits.
struct Uuid([u8; 16]);

impl std::fmt::Display for Uuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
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
        assert_eq!(
            reader.page_header(),
            Ok(PageInfo {
                unpacked: 300,
                packed: 20,
                uncompressed_prefix: 0,
                is_compressed: true,
            })
        );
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

    #[test]
    fn overflowing_thrift_field_delta_is_corrupt_not_panic() {
        // Explicit field ID = i64::MAX (zigzag = 0xFFFF_FFFF_FFFF_FFFE, bool true kind=1),
        // followed by delta +1 (0x11) which would overflow i64.
        let crafted = [
            0x01, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x11, 0x00,
        ];
        let mut reader = Thrift {
            bytes: &crafted,
            at: 0,
        };
        assert_eq!(reader.page_header(), Err("corrupt"));
    }

    #[test]
    fn attachment_cap_does_not_exhaust_walker() {
        let mut walker = Walker {
            top: PathBuf::from("bundle.zip"),
            commit_oid: None,
            bytes_left: 1024,
            entries_left: 10,
            exhausted: false,
            attachment_entries_left: 10,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
            units: Vec::new(),
        };
        walker.note_skipped(Path::new("bundle.zip!/a.parquet"), "limit_size");
        assert!(
            !walker.exhausted,
            "note_skipped must not set Walker::exhausted"
        );
        assert!(walker.take_entry(Path::new("bundle.zip")));
    }

    #[test]
    fn brotli_and_lz4_page_bombs_are_rejected_before_unbounded_unpack() {
        use parquet::basic::{BrotliLevel, Compression};
        use parquet::data_type::ByteArray;
        use parquet::file::properties::WriterProperties;
        use parquet::file::writer::SerializedFileWriter;
        use parquet::schema::parser::parse_message_type;
        use std::io::Write as _;
        use std::sync::Arc;

        // Deterministic incompressible bytes so the legitimate compressed page
        // is large enough to hold our compressed 16 MiB zero-bomb in-place.
        let mut noise = vec![0u8; 96 * 1024];
        let mut x = 0x1234_5678_9abc_def0u64;
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }

        let make_bomb_parquet = |compression: Compression, bomb: &[u8]| -> Vec<u8> {
            let schema =
                Arc::new(parse_message_type("message schema { REQUIRED BINARY data; }").unwrap());
            let props = Arc::new(
                WriterProperties::builder()
                    .set_compression(compression)
                    .set_dictionary_enabled(false)
                    .build(),
            );
            let mut pq = Vec::new();
            {
                let mut writer = SerializedFileWriter::new(&mut pq, schema, props).unwrap();
                let mut rg = writer.next_row_group().unwrap();
                if let Some(mut col) = rg.next_column().unwrap() {
                    col.typed::<parquet::data_type::ByteArrayType>()
                        .write_batch(&[ByteArray::from(noise.clone())], None, None)
                        .unwrap();
                    col.close().unwrap();
                }
                rg.close().unwrap();
                writer.close().unwrap();
            }
            // Locate the data page payload inside the column chunk and overwrite
            // it in-place with the bomb while keeping compressed_page_size intact.
            let reader = SerializedFileReader::new(Bytes::copy_from_slice(&pq)).unwrap();
            let col = reader.metadata().row_group(0).column(0);
            let (start, length) = col.byte_range();
            let start = start as usize;
            let end = (start as u64 + length) as usize;
            let mut t = Thrift {
                bytes: &pq[start..end],
                at: 0,
            };
            let info = t.page_header().unwrap();
            let payload_start = start + t.at;
            let payload_len = info.packed as usize;
            assert!(
                bomb.len() <= payload_len,
                "bomb ({}) must fit in page payload ({payload_len})",
                bomb.len()
            );
            pq[payload_start..payload_start + bomb.len()].copy_from_slice(bomb);
            pq
        };

        // 16 MiB zero-bomb compressed with Brotli (~30 bytes).
        let zeros = vec![0u8; 16 * 1024 * 1024];
        let mut brotli_bomb = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut brotli_bomb, 4096, 6, 22);
            enc.write_all(&zeros).unwrap();
        }
        let brotli_pq =
            make_bomb_parquet(Compression::BROTLI(BrotliLevel::default()), &brotli_bomb);

        // 16 MiB zero-bomb compressed as an LZ4 frame (~66 KiB).
        let mut lz4_bomb = Vec::new();
        {
            let mut enc = lz4_flex::frame::FrameEncoder::new(&mut lz4_bomb);
            enc.write_all(&zeros).unwrap();
            enc.finish().unwrap();
        }
        #[allow(deprecated)]
        let lz4_pq = make_bomb_parquet(Compression::LZ4, &lz4_bomb);

        for (label, pq) in [("brotli", &brotli_pq), ("lz4", &lz4_pq)] {
            let reader = SerializedFileReader::new(Bytes::copy_from_slice(pq)).unwrap();
            let res = unpacked_size(
                pq,
                reader.metadata().row_group(0),
                crate::container::MAX_UNPACKED_BYTES,
            );
            assert!(
                matches!(res, Err(("limit_ratio", spent)) if spent > 0),
                "{label} page bomb claiming ~96 KiB but unpacking to 16 MiB must be rejected, got {res:?}"
            );
        }

        // Legitimate Brotli and LZ4 Parquet files still scan normally.
        #[allow(deprecated)]
        for compression in [
            Compression::BROTLI(BrotliLevel::default()),
            Compression::LZ4,
            Compression::LZ4_RAW,
        ] {
            let schema = Arc::new(
                parse_message_type("message schema { REQUIRED BYTE_ARRAY email (UTF8); }").unwrap(),
            );
            let props = Arc::new(
                WriterProperties::builder()
                    .set_compression(compression)
                    .build(),
            );
            let mut pq = Vec::new();
            {
                let mut writer = SerializedFileWriter::new(&mut pq, schema, props).unwrap();
                let mut rg = writer.next_row_group().unwrap();
                if let Some(mut col) = rg.next_column().unwrap() {
                    col.typed::<parquet::data_type::ByteArrayType>()
                        .write_batch(&[ByteArray::from("alice@example.com")], None, None)
                        .unwrap();
                    col.close().unwrap();
                }
                rg.close().unwrap();
                writer.close().unwrap();
            }
            let units = crate::container::expand(Path::new("ok.parquet"), None, &pq);
            assert!(
                units.iter().any(|u| matches!(
                    u,
                    veripii_core::ScanUnit::Text { content, .. }
                        if String::from_utf8_lossy(content).contains("alice@example.com")
                )),
                "valid {compression:?} parquet must still scan"
            );
        }
    }

    #[test]
    fn bad_brotli_row_group_does_not_hide_later_row_groups() {
        use parquet::basic::{BrotliLevel, Compression};
        use parquet::data_type::ByteArray;
        use parquet::file::properties::WriterProperties;
        use parquet::file::writer::SerializedFileWriter;
        use parquet::schema::parser::parse_message_type;
        use std::sync::Arc;

        let schema = Arc::new(
            parse_message_type("message schema { REQUIRED BYTE_ARRAY email (UTF8); }").unwrap(),
        );
        let props = Arc::new(
            WriterProperties::builder()
                .set_compression(Compression::BROTLI(BrotliLevel::default()))
                .set_dictionary_enabled(false)
                .build(),
        );
        let mut pq = Vec::new();
        {
            let mut writer = SerializedFileWriter::new(&mut pq, schema, props).unwrap();
            // Row group 0: legitimate data whose compressed payload we will corrupt.
            let mut rg0 = writer.next_row_group().unwrap();
            if let Some(mut col) = rg0.next_column().unwrap() {
                col.typed::<parquet::data_type::ByteArrayType>()
                    .write_batch(&[ByteArray::from("first@example.com")], None, None)
                    .unwrap();
                col.close().unwrap();
            }
            rg0.close().unwrap();
            // Row group 1: valid row group with an email that must still be found.
            let mut rg1 = writer.next_row_group().unwrap();
            if let Some(mut col) = rg1.next_column().unwrap() {
                col.typed::<parquet::data_type::ByteArrayType>()
                    .write_batch(&[ByteArray::from("later-rg@example.com")], None, None)
                    .unwrap();
                col.close().unwrap();
            }
            rg1.close().unwrap();
            writer.close().unwrap();
        }

        // Corrupt the compressed page payload of row group 0 in-place.
        let reader = SerializedFileReader::new(Bytes::copy_from_slice(&pq)).unwrap();
        let col0 = reader.metadata().row_group(0).column(0);
        let (start, length) = col0.byte_range();
        let start = start as usize;
        let end = (start as u64 + length) as usize;
        let mut t = Thrift {
            bytes: &pq[start..end],
            at: 0,
        };
        let info = t.page_header().unwrap();
        let payload_start = start + t.at;
        let payload_end = payload_start + info.packed as usize;
        // Overwrite with invalid Brotli bytes.
        pq[payload_start..payload_end].fill(0xff);

        let units = crate::container::expand(Path::new("two_rg.parquet"), None, &pq);
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Text { content, .. }
                    if String::from_utf8_lossy(content).contains("later-rg@example.com")
            )),
            "row group 1 email must still be scanned when row group 0 has a corrupt Brotli page"
        );
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Skipped { reason, .. } if reason == "corrupt"
            )),
            "row group 0 corrupt Brotli page must produce a visible corrupt skip"
        );
    }

    #[test]
    fn repeated_bad_row_groups_charge_budget_and_end_with_limit_size() {
        use parquet::basic::{BrotliLevel, Compression};
        use parquet::data_type::ByteArray;
        use parquet::file::properties::WriterProperties;
        use parquet::file::writer::SerializedFileWriter;
        use parquet::schema::parser::parse_message_type;
        use std::io::Write as _;
        use std::sync::Arc;

        // Deterministic incompressible 96 KiB block so each row group's page
        // payload is large enough to overwrite with a compressed 16 MiB bomb.
        let mut noise = vec![0u8; 96 * 1024];
        let mut x = 0x1234_5678_9abc_def0u64;
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let zeros = vec![0u8; 16 * 1024 * 1024];
        let mut bomb = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut bomb, 4096, 6, 22);
            enc.write_all(&zeros).unwrap();
        }

        let schema =
            Arc::new(parse_message_type("message schema { REQUIRED BINARY data; }").unwrap());
        let props = Arc::new(
            WriterProperties::builder()
                .set_compression(Compression::BROTLI(BrotliLevel::default()))
                .set_dictionary_enabled(false)
                .build(),
        );
        let mut pq = Vec::new();
        {
            let mut writer = SerializedFileWriter::new(&mut pq, schema, props).unwrap();
            for _ in 0..3 {
                let mut rg = writer.next_row_group().unwrap();
                if let Some(mut col) = rg.next_column().unwrap() {
                    col.typed::<parquet::data_type::ByteArrayType>()
                        .write_batch(&[ByteArray::from(noise.clone())], None, None)
                        .unwrap();
                    col.close().unwrap();
                }
                rg.close().unwrap();
            }
            writer.close().unwrap();
        }

        // Overwrite every row group's page payload with the Brotli bomb.
        let reader = SerializedFileReader::new(Bytes::copy_from_slice(&pq)).unwrap();
        let ranges: Vec<(usize, usize)> = reader
            .metadata()
            .row_groups()
            .iter()
            .map(|rg| {
                let (s, l) = rg.column(0).byte_range();
                (s as usize, (s + l) as usize)
            })
            .collect();
        for (start, end) in ranges {
            let mut t = Thrift {
                bytes: &pq[start..end],
                at: 0,
            };
            let _ = t.page_header().unwrap();
            let payload_start = start + t.at;
            pq[payload_start..payload_start + bomb.len()].copy_from_slice(&bomb);
        }

        // Budget enough for one 96 KiB row group probe, but not two: the second
        // row group must stop with `limit_size` instead of repeating the probe.
        let mut walker = Walker {
            top: PathBuf::from("bombs.parquet"),
            commit_oid: None,
            bytes_left: 160 * 1024,
            entries_left: 10,
            exhausted: false,
            attachment_entries_left: crate::container::MAX_ENTRIES,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
            units: Vec::new(),
        };
        let res = walker.parquet(Path::new("bombs.parquet"), &pq, 0);
        assert_eq!(
            res,
            Err("limit_size"),
            "repeated failing row groups must charge unpack_left and end with limit_size"
        );
    }

    #[test]
    fn twelve_thousand_gzip_blobs_in_parquet_do_not_starve_later_archive_entries() {
        use parquet::data_type::ByteArray;
        use parquet::file::properties::WriterProperties;
        use parquet::file::writer::SerializedFileWriter;
        use parquet::schema::parser::parse_message_type;
        use std::io::Write as _;
        use std::sync::Arc;

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"ok").unwrap();
        let gz_blob = gz.finish().unwrap();

        let schema =
            Arc::new(parse_message_type("message schema { REQUIRED BINARY data; }").unwrap());
        let props = Arc::new(WriterProperties::builder().build());
        let mut parquet_bytes = Vec::new();
        {
            let mut writer = SerializedFileWriter::new(&mut parquet_bytes, schema, props).unwrap();
            let mut rg = writer.next_row_group().unwrap();
            if let Some(mut col) = rg.next_column().unwrap() {
                let values: Vec<ByteArray> = (0..12_000)
                    .map(|_| ByteArray::from(gz_blob.clone()))
                    .collect();
                col.typed::<parquet::data_type::ByteArrayType>()
                    .write_batch(&values, None, None)
                    .unwrap();
                col.close().unwrap();
            }
            rg.close().unwrap();
            writer.close().unwrap();
        }

        // Put the Parquet file before `after.txt` inside a ZIP archive.
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("many.parquet", opts).unwrap();
            zip.write_all(&parquet_bytes).unwrap();
            zip.start_file("after.txt", opts).unwrap();
            zip.write_all(b"alice.smith@example.com\n").unwrap();
            zip.finish().unwrap();
        }

        let units = crate::container::expand(Path::new("bundle.zip"), None, &zip_buf.into_inner());
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Text { content, .. }
                    if String::from_utf8_lossy(content).contains("alice.smith@example.com")
            )),
            "archive entry after a Parquet file with 12,000 gzip blobs must still be scanned"
        );
        assert!(
            units.iter().any(|u| matches!(
                u,
                veripii_core::ScanUnit::Skipped { reason, .. } if reason == "limit_entries"
            )),
            "attachment entry limit must produce a visible limit_entries skip"
        );
    }
}
