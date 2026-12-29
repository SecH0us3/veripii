//! Apache Arrow IPC (File / Stream) and Feather v1/v2 extractor, pure-Rust and in-memory.
//!
//! Includes a minimal bounds-checked FlatBuffers reader, `LZ4_FRAME` and `ZSTD`
//! body decompression, dictionary (`isDelta`) support, nested types, `Utf8View` /
//! `BinaryView`, and Feather v1 `CTable` decoding. All decompressed buffers and
//! row chunks stay in `Zeroizing` memory.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::avro::{format_date, format_timestamp_millis};
use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, is_container, join};

const ARROW_MAGIC: &[u8] = b"ARROW1";
const ARROW_FILE_MAGIC: &[u8] = b"ARROW1\0\0";
const FEATHER_V1_MAGIC: &[u8] = b"FEA1";
const CONTINUATION: u32 = 0xFFFF_FFFF;

const ROW_COST: usize = 32;
const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_COLUMNS: usize = 10_000;

pub(crate) fn is_arrow(path: &Path, head: &[u8]) -> bool {
    if head.starts_with(ARROW_FILE_MAGIC) {
        return true;
    }
    if head.starts_with(FEATHER_V1_MAGIC) && head.contains(&0) {
        return true;
    }
    let ext_ok = path.extension().is_some_and(|e| {
        e.eq_ignore_ascii_case("arrow")
            || e.eq_ignore_ascii_case("arrows")
            || e.eq_ignore_ascii_case("feather")
    });
    if ext_ok
        && head.len() >= 16
        && head.starts_with(&[0xFF, 0xFF, 0xFF, 0xFF])
        && head.contains(&0)
    {
        let meta_len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        return meta_len > 0 && meta_len <= MAX_METADATA_BYTES;
    }
    false
}

// --- Bounds-checked FlatBuffers reader ---

#[derive(Clone, Copy)]
struct Fb<'a> {
    buf: &'a [u8],
}

#[derive(Clone, Copy)]
struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable: usize,
    vtable_len: usize,
}

impl<'a> Fb<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn u8_at(&self, pos: usize) -> Option<u8> {
        self.buf.get(pos).copied()
    }

    fn u16_at(&self, pos: usize) -> Option<u16> {
        let s = self.buf.get(pos..pos.checked_add(2)?)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32_at(&self, pos: usize) -> Option<u32> {
        let s = self.buf.get(pos..pos.checked_add(4)?)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn i32_at(&self, pos: usize) -> Option<i32> {
        let s = self.buf.get(pos..pos.checked_add(4)?)?;
        Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn i64_at(&self, pos: usize) -> Option<i64> {
        let s = self.buf.get(pos..pos.checked_add(8)?)?;
        Some(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn root_table(&self) -> Result<Table<'a>, Reason> {
        let off = self.u32_at(0).ok_or("corrupt")? as usize;
        self.table_at(off)
    }

    fn table_at(&self, pos: usize) -> Result<Table<'a>, Reason> {
        let soff = self.i32_at(pos).ok_or("corrupt")?;
        let vtable = if soff >= 0 {
            pos.checked_sub(soff as usize)
        } else {
            pos.checked_add(soff.unsigned_abs() as usize)
        }
        .ok_or("corrupt")?;
        let vtable_len = self.u16_at(vtable).ok_or("corrupt")? as usize;
        if vtable_len < 4
            || vtable
                .checked_add(vtable_len)
                .is_none_or(|e| e > self.buf.len())
        {
            return Err("corrupt");
        }
        Ok(Table {
            buf: self.buf,
            pos,
            vtable,
            vtable_len,
        })
    }

    fn str_at(&self, pos: usize) -> Result<&'a str, Reason> {
        let len = self.u32_at(pos).ok_or("corrupt")? as usize;
        let start = pos.checked_add(4).ok_or("corrupt")?;
        let end = start.checked_add(len).ok_or("corrupt")?;
        let s = self.buf.get(start..end).ok_or("corrupt")?;
        std::str::from_utf8(s).map_err(|_| "corrupt")
    }
}

impl<'a> Table<'a> {
    fn fb(&self) -> Fb<'a> {
        Fb { buf: self.buf }
    }

    fn field_pos(&self, slot: usize) -> Option<usize> {
        let vt_off = 4usize.checked_add(slot.checked_mul(2)?)?;
        if vt_off + 2 > self.vtable_len {
            return None;
        }
        let rel = self.fb().u16_at(self.vtable + vt_off)? as usize;
        if rel == 0 {
            return None;
        }
        let pos = self.pos.checked_add(rel)?;
        (pos < self.buf.len()).then_some(pos)
    }

    fn u8(&self, slot: usize, default: u8) -> u8 {
        self.field_pos(slot)
            .and_then(|p| self.fb().u8_at(p))
            .unwrap_or(default)
    }

    fn i16(&self, slot: usize, default: i16) -> i16 {
        self.field_pos(slot)
            .and_then(|p| {
                let s = self.buf.get(p..p.checked_add(2)?)?;
                Some(i16::from_le_bytes([s[0], s[1]]))
            })
            .unwrap_or(default)
    }

    fn i32(&self, slot: usize, default: i32) -> i32 {
        self.field_pos(slot)
            .and_then(|p| self.fb().i32_at(p))
            .unwrap_or(default)
    }

    fn i64(&self, slot: usize, default: i64) -> i64 {
        self.field_pos(slot)
            .and_then(|p| self.fb().i64_at(p))
            .unwrap_or(default)
    }

    fn bool(&self, slot: usize, default: bool) -> bool {
        self.u8(slot, u8::from(default)) != 0
    }

    fn string(&self, slot: usize) -> Result<Option<&'a str>, Reason> {
        let Some(p) = self.field_pos(slot) else {
            return Ok(None);
        };
        let off = self.fb().u32_at(p).ok_or("corrupt")? as usize;
        let target = p.checked_add(off).ok_or("corrupt")?;
        Ok(Some(self.fb().str_at(target)?))
    }

    fn table(&self, slot: usize) -> Result<Option<Table<'a>>, Reason> {
        let Some(p) = self.field_pos(slot) else {
            return Ok(None);
        };
        let off = self.fb().u32_at(p).ok_or("corrupt")? as usize;
        let target = p.checked_add(off).ok_or("corrupt")?;
        Ok(Some(self.fb().table_at(target)?))
    }

    /// Returns `(vector_data_start, len)`.
    fn vector(&self, slot: usize) -> Result<Option<(usize, usize)>, Reason> {
        let Some(p) = self.field_pos(slot) else {
            return Ok(None);
        };
        let off = self.fb().u32_at(p).ok_or("corrupt")? as usize;
        let vec_pos = p.checked_add(off).ok_or("corrupt")?;
        let len = self.fb().u32_at(vec_pos).ok_or("corrupt")? as usize;
        let start = vec_pos.checked_add(4).ok_or("corrupt")?;
        if start > self.buf.len() {
            return Err("corrupt");
        }
        Ok(Some((start, len)))
    }

    fn vector_table(&self, slot: usize, idx: usize) -> Result<Option<Table<'a>>, Reason> {
        let Some((start, len)) = self.vector(slot)? else {
            return Ok(None);
        };
        if idx >= len {
            return Ok(None);
        }
        let elem_pos = start
            .checked_add(idx.checked_mul(4).ok_or("corrupt")?)
            .ok_or("corrupt")?;
        let off = self.fb().u32_at(elem_pos).ok_or("corrupt")? as usize;
        let target = elem_pos.checked_add(off).ok_or("corrupt")?;
        Ok(Some(self.fb().table_at(target)?))
    }
}

// --- Arrow schema representation ---

#[derive(Debug, Clone)]
enum ArrowType {
    Null,
    Int {
        bit_width: i32,
        is_signed: bool,
    },
    Float {
        precision: i16,
    },
    Bool,
    Utf8,
    LargeUtf8,
    Utf8View,
    Binary,
    LargeBinary,
    BinaryView,
    FixedSizeBinary {
        byte_width: usize,
    },
    Decimal {
        scale: i32,
        bit_width: i32,
    },
    Date {
        unit: i16,
    },
    Time {
        unit: i16,
        bit_width: i32,
    },
    Timestamp {
        unit: i16,
    },
    List {
        child: Box<ArrowField>,
    },
    LargeList {
        child: Box<ArrowField>,
    },
    FixedSizeList {
        child: Box<ArrowField>,
        list_size: usize,
    },
    Struct {
        children: Vec<ArrowField>,
    },
    Map {
        entries: Box<ArrowField>,
    },
    Union {
        mode: i16,
        type_ids: Vec<i32>,
        children: Vec<ArrowField>,
    },
    Unsupported,
}

#[derive(Debug, Clone)]
struct ArrowField {
    name: String,
    ty: ArrowType,
    dict_id: Option<i64>,
    dict_index_bits: i32,
    dict_index_signed: bool,
}

fn parse_field(t: Table<'_>, depth: usize, count: &mut usize) -> Result<ArrowField, Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("unsupported");
    }
    *count = count
        .checked_add(1)
        .filter(|&c| c <= MAX_COLUMNS)
        .ok_or("unsupported")?;
    let name = t.string(0)?.unwrap_or("").to_string();
    let type_tag = t.u8(2, 0);
    let type_tbl = t.table(3)?;
    let dict_tbl = t.table(4)?;
    let (dict_id, dict_index_bits, dict_index_signed) = match dict_tbl {
        Some(dt) => {
            let id = dt.i64(0, 0);
            let (bits, signed) = match dt.table(1)? {
                Some(it) => (it.i32(0, 32), it.bool(1, true)),
                None => (32, true),
            };
            (Some(id), bits, signed)
        }
        None => (None, 32, true),
    };

    let mut parse_children = || -> Result<Vec<ArrowField>, Reason> {
        let Some((_, len)) = t.vector(5)? else {
            return Ok(Vec::new());
        };
        let mut children = Vec::with_capacity(len.min(MAX_COLUMNS));
        for i in 0..len {
            let ct = t.vector_table(5, i)?.ok_or("corrupt")?;
            children.push(parse_field(ct, depth + 1, count)?);
        }
        Ok(children)
    };

    let ty = match type_tag {
        1 => ArrowType::Null,
        2 => {
            let tt = type_tbl.ok_or("corrupt")?;
            ArrowType::Int {
                bit_width: tt.i32(0, 32),
                is_signed: tt.bool(1, true),
            }
        }
        3 => {
            let tt = type_tbl.ok_or("corrupt")?;
            ArrowType::Float {
                precision: tt.i16(0, 2),
            }
        }
        4 => ArrowType::Binary,
        5 => ArrowType::Utf8,
        6 => ArrowType::Bool,
        7 => {
            let tt = type_tbl.ok_or("corrupt")?;
            ArrowType::Decimal {
                scale: tt.i32(1, 0),
                bit_width: tt.i32(2, 128),
            }
        }
        8 => {
            let unit = type_tbl.map(|tt| tt.i16(0, 1)).unwrap_or(1);
            ArrowType::Date { unit }
        }
        9 => {
            let (unit, bw) = type_tbl
                .map(|tt| (tt.i16(0, 1), tt.i32(1, 32)))
                .unwrap_or((1, 32));
            ArrowType::Time {
                unit,
                bit_width: bw,
            }
        }
        10 => {
            let unit = type_tbl.map(|tt| tt.i16(0, 0)).unwrap_or(0);
            ArrowType::Timestamp { unit }
        }
        12 => {
            let mut children = parse_children()?;
            let child = children.pop().ok_or("corrupt")?;
            ArrowType::List {
                child: Box::new(child),
            }
        }
        13 => ArrowType::Struct {
            children: parse_children()?,
        },
        14 => {
            let tt = type_tbl.ok_or("corrupt")?;
            let mode = tt.i16(0, 0);
            let mut type_ids = Vec::new();
            if let Some((start, len)) = tt.vector(1)? {
                for i in 0..len {
                    let p = start
                        .checked_add(i.checked_mul(4).ok_or("corrupt")?)
                        .ok_or("corrupt")?;
                    type_ids.push(tt.fb().i32_at(p).ok_or("corrupt")?);
                }
            }
            ArrowType::Union {
                mode,
                type_ids,
                children: parse_children()?,
            }
        }
        15 => {
            let tt = type_tbl.ok_or("corrupt")?;
            let bw = usize::try_from(tt.i32(0, 0)).map_err(|_| "corrupt")?;
            ArrowType::FixedSizeBinary { byte_width: bw }
        }
        16 => {
            let tt = type_tbl.ok_or("corrupt")?;
            let ls = usize::try_from(tt.i32(0, 0)).map_err(|_| "corrupt")?;
            let mut children = parse_children()?;
            let child = children.pop().ok_or("corrupt")?;
            ArrowType::FixedSizeList {
                child: Box::new(child),
                list_size: ls,
            }
        }
        17 => {
            let mut children = parse_children()?;
            let entries = children.pop().ok_or("corrupt")?;
            ArrowType::Map {
                entries: Box::new(entries),
            }
        }
        19 => ArrowType::LargeBinary,
        20 => ArrowType::LargeUtf8,
        21 => {
            let mut children = parse_children()?;
            let child = children.pop().ok_or("corrupt")?;
            ArrowType::LargeList {
                child: Box::new(child),
            }
        }
        23 => ArrowType::BinaryView,
        24 => ArrowType::Utf8View,
        _ => ArrowType::Unsupported,
    };

    Ok(ArrowField {
        name,
        ty,
        dict_id,
        dict_index_bits,
        dict_index_signed,
    })
}

fn parse_schema(t: Table<'_>) -> Result<Vec<ArrowField>, Reason> {
    let Some((_, len)) = t.vector(1)? else {
        return Ok(Vec::new());
    };
    let mut fields = Vec::with_capacity(len.min(MAX_COLUMNS));
    let mut count = 0usize;
    for i in 0..len {
        let ft = t.vector_table(1, i)?.ok_or("corrupt")?;
        fields.push(parse_field(ft, 0, &mut count)?);
    }
    Ok(fields)
}

#[derive(Clone, Copy)]
struct FieldNode {
    length: usize,
}

#[derive(Clone, Copy)]
struct BufferRange {
    offset: usize,
    length: usize,
}

struct Batch<'a> {
    body: &'a [u8],
    nodes: Vec<FieldNode>,
    buffers: Vec<BufferRange>,
    compression: Option<i8>,
    variadic_counts: Vec<usize>,
}

impl<'a> Batch<'a> {
    fn parse(header: Table<'_>, body: &'a [u8]) -> Result<Self, Reason> {
        let mut nodes = Vec::new();
        if let Some((start, len)) = header.vector(1)? {
            for i in 0..len {
                let p = start
                    .checked_add(i.checked_mul(16).ok_or("corrupt")?)
                    .ok_or("corrupt")?;
                let length = header.fb().i64_at(p).ok_or("corrupt")?;
                let length = usize::try_from(length).map_err(|_| "corrupt")?;
                nodes.push(FieldNode { length });
            }
        }
        let mut buffers = Vec::new();
        if let Some((start, len)) = header.vector(2)? {
            for i in 0..len {
                let p = start
                    .checked_add(i.checked_mul(16).ok_or("corrupt")?)
                    .ok_or("corrupt")?;
                let offset = header.fb().i64_at(p).ok_or("corrupt")?;
                let length = header.fb().i64_at(p + 8).ok_or("corrupt")?;
                let offset = usize::try_from(offset).map_err(|_| "corrupt")?;
                let length = usize::try_from(length).map_err(|_| "corrupt")?;
                let end = offset.checked_add(length).ok_or("corrupt")?;
                if end > body.len() {
                    return Err("corrupt");
                }
                buffers.push(BufferRange { offset, length });
            }
        }
        let compression = header.table(3)?.map(|ct| ct.u8(0, 0) as i8);
        let mut variadic_counts = Vec::new();
        if let Some((start, len)) = header.vector(4)? {
            for i in 0..len {
                let p = start
                    .checked_add(i.checked_mul(8).ok_or("corrupt")?)
                    .ok_or("corrupt")?;
                let c = header.fb().i64_at(p).ok_or("corrupt")?;
                variadic_counts.push(usize::try_from(c).map_err(|_| "corrupt")?);
            }
        }
        Ok(Self {
            body,
            nodes,
            buffers,
            compression,
            variadic_counts,
        })
    }

    fn read_buffer(&self, walker: &mut Walker, idx: usize) -> Result<Zeroizing<Vec<u8>>, Reason> {
        let range = *self.buffers.get(idx).ok_or("corrupt")?;
        let end = range.offset.checked_add(range.length).ok_or("corrupt")?;
        let raw = self.body.get(range.offset..end).ok_or("corrupt")?;
        if raw.is_empty() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let Some(codec) = self.compression else {
            return Ok(Zeroizing::new(raw.to_vec()));
        };
        if raw.len() < 8 {
            return Err("corrupt");
        }
        let uncomp_len = i64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let payload = &raw[8..];
        if uncomp_len == -1 {
            return Ok(Zeroizing::new(payload.to_vec()));
        }
        if uncomp_len < 0 {
            return Err("corrupt");
        }
        let packed = payload.len() as u64;
        let by_ratio = packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES);
        let allowed = by_ratio.min(walker.bytes_left);
        if (uncomp_len as u64) > allowed {
            return Err(if allowed == walker.bytes_left {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        let mut out = Zeroizing::new(Vec::new());
        match codec {
            0 => {
                // LZ4_FRAME
                let mut dec = lz4_flex::frame::FrameDecoder::new(payload).take(allowed + 1);
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
            }
            1 => {
                // ZSTD
                let mut dec = crate::image::ZstdFrames::new(payload).take(allowed + 1);
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
            }
            _ => return Err("unsupported"),
        }
        if (out.len() as u64) > allowed {
            return Err(if allowed == walker.bytes_left {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        walker.bytes_left = walker.bytes_left.saturating_sub(out.len() as u64);
        Ok(out)
    }
}

struct DecodedCol {
    validity: Option<Vec<bool>>,
    values: Vec<Zeroizing<String>>,
    /// For binary columns, raw bytes are kept separately for attachment detection.
    raw_blobs: Option<Vec<Zeroizing<Vec<u8>>>>,
}

impl DecodedCol {
    fn is_valid(&self, row: usize) -> bool {
        self.validity
            .as_ref()
            .is_none_or(|v| v.get(row).copied().unwrap_or(false))
    }

    fn format_row(&self, row: usize, out: &mut String, blob: &mut impl FnMut(&[u8], &mut String)) {
        if !self.is_valid(row) {
            return;
        }
        if let Some(blobs) = &self.raw_blobs {
            if let Some(raw) = blobs.get(row) {
                blob(raw, out);
            }
            return;
        }
        if let Some(s) = self.values.get(row) {
            push_sanitized(out, s);
        }
    }
}

fn decode_validity(buf: &[u8], len: usize) -> Option<Vec<bool>> {
    if buf.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(len.min(4096));
    for i in 0..len {
        let byte = buf.get(i / 8).copied().unwrap_or(0);
        out.push((byte >> (i % 8)) & 1 != 0);
    }
    Some(out)
}

fn read_int_at(buf: &[u8], idx: usize, bit_width: i32, is_signed: bool) -> Result<i128, Reason> {
    match (bit_width, is_signed) {
        (8, true) => Ok(i128::from(*buf.get(idx).ok_or("corrupt")? as i8)),
        (8, false) => Ok(i128::from(*buf.get(idx).ok_or("corrupt")?)),
        (16, true) => {
            let p = idx.checked_mul(2).ok_or("corrupt")?;
            let s = buf.get(p..p + 2).ok_or("corrupt")?;
            Ok(i128::from(i16::from_le_bytes([s[0], s[1]])))
        }
        (16, false) => {
            let p = idx.checked_mul(2).ok_or("corrupt")?;
            let s = buf.get(p..p + 2).ok_or("corrupt")?;
            Ok(i128::from(u16::from_le_bytes([s[0], s[1]])))
        }
        (32, true) => {
            let p = idx.checked_mul(4).ok_or("corrupt")?;
            let s = buf.get(p..p + 4).ok_or("corrupt")?;
            Ok(i128::from(i32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        (32, false) => {
            let p = idx.checked_mul(4).ok_or("corrupt")?;
            let s = buf.get(p..p + 4).ok_or("corrupt")?;
            Ok(i128::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        (64, true) => {
            let p = idx.checked_mul(8).ok_or("corrupt")?;
            let s = buf.get(p..p + 8).ok_or("corrupt")?;
            Ok(i128::from(i64::from_le_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ])))
        }
        (64, false) => {
            let p = idx.checked_mul(8).ok_or("corrupt")?;
            let s = buf.get(p..p + 8).ok_or("corrupt")?;
            Ok(i128::from(u64::from_le_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ])))
        }
        _ => Err("unsupported"),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_field(
    walker: &mut Walker,
    field: &ArrowField,
    batch: &Batch<'_>,
    node_idx: &mut usize,
    buf_idx: &mut usize,
    var_idx: &mut usize,
    dicts: &HashMap<i64, Vec<Zeroizing<String>>>,
    depth: usize,
) -> Result<DecodedCol, Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("unsupported");
    }
    let node = *batch.nodes.get(*node_idx).ok_or("corrupt")?;
    *node_idx += 1;
    let len = node.length;

    // Dictionary-encoded column: physical buffers hold integer indices.
    if let Some(dict_id) = field.dict_id {
        let vbuf = batch.read_buffer(walker, *buf_idx)?;
        *buf_idx += 1;
        let ibuf = batch.read_buffer(walker, *buf_idx)?;
        *buf_idx += 1;
        let validity = decode_validity(&vbuf, len);
        let dict = dicts.get(&dict_id);
        let mut values = Vec::with_capacity(len.min(4096));
        for i in 0..len {
            if validity.as_ref().is_some_and(|v| !v[i]) {
                values.push(Zeroizing::new(String::new()));
                continue;
            }
            let idx = read_int_at(&ibuf, i, field.dict_index_bits, field.dict_index_signed)?;
            let val = usize::try_from(idx)
                .ok()
                .and_then(|u| dict.and_then(|d| d.get(u)))
                .cloned()
                .unwrap_or_default();
            values.push(val);
        }
        return Ok(DecodedCol {
            validity,
            values,
            raw_blobs: None,
        });
    }

    match &field.ty {
        ArrowType::Null => Ok(DecodedCol {
            validity: None,
            values: vec![Zeroizing::new(String::new()); len],
            raw_blobs: None,
        }),
        ArrowType::Bool => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let b = dbuf.get(i / 8).copied().unwrap_or(0);
                let bit = (b >> (i % 8)) & 1 != 0;
                values.push(Zeroizing::new(
                    if bit { "true" } else { "false" }.to_string(),
                ));
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Int {
            bit_width,
            is_signed,
        } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                } else {
                    let v = read_int_at(&dbuf, i, *bit_width, *is_signed)?;
                    values.push(Zeroizing::new(v.to_string()));
                }
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Float { precision } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let s = match precision {
                    1 => {
                        let p = i.checked_mul(4).ok_or("corrupt")?;
                        let b = dbuf.get(p..p + 4).ok_or("corrupt")?;
                        format!("{}", f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    }
                    2 => {
                        let p = i.checked_mul(8).ok_or("corrupt")?;
                        let b = dbuf.get(p..p + 8).ok_or("corrupt")?;
                        format!(
                            "{}",
                            f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                        )
                    }
                    _ => String::new(),
                };
                values.push(Zeroizing::new(s));
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Decimal { scale, bit_width } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let byte_w = (*bit_width / 8).max(16) as usize;
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let p = i.checked_mul(byte_w).ok_or("corrupt")?;
                let raw = dbuf
                    .get(p..p.checked_add(byte_w).ok_or("corrupt")?)
                    .ok_or("corrupt")?;
                if byte_w == 16 {
                    let v = i128::from_le_bytes(raw.try_into().map_err(|_| "corrupt")?);
                    let mut s = Zeroizing::new(String::new());
                    format_i128_scaled(v, (*scale).max(0) as usize, &mut s);
                    values.push(s);
                } else {
                    values.push(Zeroizing::new(String::new()));
                }
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Date { unit } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let mut s = Zeroizing::new(String::new());
                if *unit == 0 {
                    let days = read_int_at(&dbuf, i, 32, true)? as i64;
                    format_date(days, &mut s);
                } else {
                    let ms = read_int_at(&dbuf, i, 64, true)? as i64;
                    format_date(ms.div_euclid(86_400_000), &mut s);
                }
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Time { unit, bit_width } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let v = read_int_at(&dbuf, i, *bit_width, true)? as i64;
                let ms = match unit {
                    0 => v.saturating_mul(1000),
                    1 => v,
                    2 => v / 1_000,
                    _ => v / 1_000_000,
                };
                let mut s = Zeroizing::new(String::new());
                let total = ms.max(0);
                let _ = write!(
                    s,
                    "{:02}:{:02}:{:02}.{:03}",
                    total / 3_600_000,
                    (total / 60_000) % 60,
                    (total / 1_000) % 60,
                    total % 1_000
                );
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Timestamp { unit } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let v = read_int_at(&dbuf, i, 64, true)? as i64;
                let ms = match unit {
                    0 => v.saturating_mul(1000),
                    1 => v,
                    2 => v / 1_000,
                    _ => v / 1_000_000,
                };
                let mut s = Zeroizing::new(String::new());
                format_timestamp_millis(ms, &mut s);
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Utf8 | ArrowType::Binary => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let obuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let is_bin = matches!(field.ty, ArrowType::Binary);
            decode_offset_var(vbuf, obuf, dbuf, len, false, is_bin)
        }
        ArrowType::LargeUtf8 | ArrowType::LargeBinary => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let obuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let is_bin = matches!(field.ty, ArrowType::LargeBinary);
            decode_offset_var(vbuf, obuf, dbuf, len, true, is_bin)
        }
        ArrowType::Utf8View | ArrowType::BinaryView => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let views = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let n_var = batch.variadic_counts.get(*var_idx).copied().unwrap_or(0);
            *var_idx += 1;
            let mut var_bufs = Vec::with_capacity(n_var.min(64));
            for _ in 0..n_var {
                var_bufs.push(batch.read_buffer(walker, *buf_idx)?);
                *buf_idx += 1;
            }
            let validity = decode_validity(&vbuf, len);
            let is_bin = matches!(field.ty, ArrowType::BinaryView);
            let mut values = Vec::new();
            let mut blobs = if is_bin {
                Some(Vec::with_capacity(len.min(4096)))
            } else {
                None
            };
            if !is_bin {
                values.reserve(len.min(4096));
            }
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    if let Some(b) = blobs.as_mut() {
                        b.push(Zeroizing::new(Vec::new()));
                    } else {
                        values.push(Zeroizing::new(String::new()));
                    }
                    continue;
                }
                let p = i.checked_mul(16).ok_or("corrupt")?;
                let view = views.get(p..p + 16).ok_or("corrupt")?;
                let slen = u32::from_le_bytes([view[0], view[1], view[2], view[3]]) as usize;
                let raw = if slen <= 12 {
                    &view[4..4 + slen]
                } else {
                    let bi = u32::from_le_bytes([view[8], view[9], view[10], view[11]]) as usize;
                    let off = u32::from_le_bytes([view[12], view[13], view[14], view[15]]) as usize;
                    let vb = var_bufs.get(bi).ok_or("corrupt")?;
                    let end = off.checked_add(slen).ok_or("corrupt")?;
                    vb.get(off..end).ok_or("corrupt")?
                };
                if let Some(b) = blobs.as_mut() {
                    b.push(Zeroizing::new(raw.to_vec()));
                } else {
                    values.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
                }
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: blobs,
            })
        }
        ArrowType::FixedSizeBinary { byte_width } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let dbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut blobs = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    blobs.push(Zeroizing::new(Vec::new()));
                    continue;
                }
                let start = i.checked_mul(*byte_width).ok_or("corrupt")?;
                let end = start.checked_add(*byte_width).ok_or("corrupt")?;
                let raw = dbuf.get(start..end).ok_or("corrupt")?;
                blobs.push(Zeroizing::new(raw.to_vec()));
            }
            Ok(DecodedCol {
                validity,
                values: Vec::new(),
                raw_blobs: Some(blobs),
            })
        }
        ArrowType::Struct { children } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let mut decoded_children = Vec::with_capacity(children.len());
            for child in children {
                decoded_children.push(decode_field(
                    walker,
                    child,
                    batch,
                    node_idx,
                    buf_idx,
                    var_idx,
                    dicts,
                    depth + 1,
                )?);
            }
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let mut s = Zeroizing::new(String::from("{"));
                for (ci, (child, dc)) in children.iter().zip(&decoded_children).enumerate() {
                    if ci > 0 {
                        s.push_str(", ");
                    }
                    push_sanitized(&mut s, &child.name);
                    s.push_str(": ");
                    dc.format_row(i, &mut s, &mut |raw, out| {
                        if !raw.contains(&0)
                            && let Ok(t) = std::str::from_utf8(raw)
                        {
                            push_sanitized(out, t);
                        }
                    });
                }
                s.push('}');
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::List { child } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let obuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let dc = decode_field(
                walker,
                child,
                batch,
                node_idx,
                buf_idx,
                var_idx,
                dicts,
                depth + 1,
            )?;
            decode_list_col(validity, obuf, &dc, len, false)
        }
        ArrowType::LargeList { child } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let obuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let dc = decode_field(
                walker,
                child,
                batch,
                node_idx,
                buf_idx,
                var_idx,
                dicts,
                depth + 1,
            )?;
            decode_list_col(validity, obuf, &dc, len, true)
        }
        ArrowType::FixedSizeList { child, list_size } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let dc = decode_field(
                walker,
                child,
                batch,
                node_idx,
                buf_idx,
                var_idx,
                dicts,
                depth + 1,
            )?;
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let mut s = Zeroizing::new(String::from("["));
                let base = i.checked_mul(*list_size).ok_or("corrupt")?;
                for j in 0..*list_size {
                    if j > 0 {
                        s.push_str(", ");
                    }
                    dc.format_row(base + j, &mut s, &mut |raw, out| {
                        if !raw.contains(&0)
                            && let Ok(t) = std::str::from_utf8(raw)
                        {
                            push_sanitized(out, t);
                        }
                    });
                }
                s.push(']');
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Map { entries } => {
            let vbuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let obuf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let validity = decode_validity(&vbuf, len);
            let dc = decode_field(
                walker,
                entries,
                batch,
                node_idx,
                buf_idx,
                var_idx,
                dicts,
                depth + 1,
            )?;
            decode_list_col(validity, obuf, &dc, len, false)
        }
        ArrowType::Union {
            mode,
            type_ids,
            children,
        } => {
            let type_buf = batch.read_buffer(walker, *buf_idx)?;
            *buf_idx += 1;
            let off_buf = if *mode == 1 {
                let b = batch.read_buffer(walker, *buf_idx)?;
                *buf_idx += 1;
                Some(b)
            } else {
                None
            };
            let mut decoded_children = Vec::with_capacity(children.len());
            for child in children {
                decoded_children.push(decode_field(
                    walker,
                    child,
                    batch,
                    node_idx,
                    buf_idx,
                    var_idx,
                    dicts,
                    depth + 1,
                )?);
            }
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let tid = i32::from(*type_buf.get(i).ok_or("corrupt")? as i8);
                let child_idx = type_ids.iter().position(|&id| id == tid).unwrap_or(0);
                let elem_idx = match &off_buf {
                    Some(ob) => read_int_at(ob, i, 32, true)? as usize,
                    None => i,
                };
                let mut s = Zeroizing::new(String::new());
                if let Some(dc) = decoded_children.get(child_idx) {
                    dc.format_row(elem_idx, &mut s, &mut |raw, out| {
                        if !raw.contains(&0)
                            && let Ok(t) = std::str::from_utf8(raw)
                        {
                            push_sanitized(out, t);
                        }
                    });
                }
                values.push(s);
            }
            Ok(DecodedCol {
                validity: None,
                values,
                raw_blobs: None,
            })
        }
        ArrowType::Unsupported => Ok(DecodedCol {
            validity: None,
            values: vec![Zeroizing::new(String::new()); len],
            raw_blobs: None,
        }),
    }
}

fn decode_offset_var(
    vbuf: Zeroizing<Vec<u8>>,
    obuf: Zeroizing<Vec<u8>>,
    dbuf: Zeroizing<Vec<u8>>,
    len: usize,
    large: bool,
    is_bin: bool,
) -> Result<DecodedCol, Reason> {
    let validity = decode_validity(&vbuf, len);
    let bits = if large { 64 } else { 32 };
    let mut prev = 0usize;
    let mut values = Vec::new();
    let mut blobs = if is_bin {
        Some(Vec::with_capacity(len.min(4096)))
    } else {
        None
    };
    if !is_bin {
        values.reserve(len.min(4096));
    }
    if len > 0 {
        let first = read_int_at(&obuf, 0, bits, true)?;
        prev = usize::try_from(first).map_err(|_| "corrupt")?;
    }
    for i in 0..len {
        let next_raw = read_int_at(&obuf, i + 1, bits, true)?;
        let next = usize::try_from(next_raw).map_err(|_| "corrupt")?;
        if next < prev {
            return Err("corrupt");
        }
        let raw = dbuf.get(prev..next).ok_or("corrupt")?;
        prev = next;
        if let Some(b) = blobs.as_mut() {
            b.push(Zeroizing::new(raw.to_vec()));
        } else {
            values.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
        }
    }
    Ok(DecodedCol {
        validity,
        values,
        raw_blobs: blobs,
    })
}

fn decode_list_col(
    validity: Option<Vec<bool>>,
    obuf: Zeroizing<Vec<u8>>,
    child: &DecodedCol,
    len: usize,
    large: bool,
) -> Result<DecodedCol, Reason> {
    let bits = if large { 64 } else { 32 };
    let mut values = Vec::with_capacity(len.min(4096));
    let mut prev = if len > 0 {
        usize::try_from(read_int_at(&obuf, 0, bits, true)?).map_err(|_| "corrupt")?
    } else {
        0
    };
    for i in 0..len {
        let next =
            usize::try_from(read_int_at(&obuf, i + 1, bits, true)?).map_err(|_| "corrupt")?;
        if next < prev {
            return Err("corrupt");
        }
        let mut s = Zeroizing::new(String::from("["));
        for j in prev..next {
            if j > prev {
                s.push_str(", ");
            }
            child.format_row(j, &mut s, &mut |raw, out| {
                if !raw.contains(&0)
                    && let Ok(t) = std::str::from_utf8(raw)
                {
                    push_sanitized(out, t);
                }
            });
        }
        s.push(']');
        values.push(s);
        prev = next;
    }
    Ok(DecodedCol {
        validity,
        values,
        raw_blobs: None,
    })
}

fn format_i128_scaled(val: i128, scale: usize, out: &mut String) {
    let neg = val < 0;
    let abs = val.unsigned_abs().to_string();
    if neg {
        out.push('-');
    }
    if scale == 0 {
        out.push_str(&abs);
    } else if abs.len() <= scale {
        out.push_str("0.");
        for _ in 0..(scale - abs.len()) {
            out.push('0');
        }
        out.push_str(&abs);
    } else {
        let split = abs.len() - scale;
        out.push_str(&abs[..split]);
        out.push('.');
        out.push_str(&abs[split..]);
    }
}

fn push_sanitized(out: &mut String, s: &str) {
    out.extend(s.chars().map(|c| match c {
        '\t' | '\n' | '\r' | '\0' => ' ',
        other => other,
    }));
}

fn find_dict_field(fields: &[ArrowField], dict_id: i64) -> Option<&ArrowField> {
    for f in fields {
        if f.dict_id == Some(dict_id) {
            return Some(f);
        }
        match &f.ty {
            ArrowType::Struct { children } => {
                if let Some(found) = find_dict_field(children, dict_id) {
                    return Some(found);
                }
            }
            ArrowType::List { child }
            | ArrowType::LargeList { child }
            | ArrowType::FixedSizeList { child, .. } => {
                if let Some(found) = find_dict_field(std::slice::from_ref(child.as_ref()), dict_id)
                {
                    return Some(found);
                }
            }
            ArrowType::Map { entries } => {
                if let Some(found) =
                    find_dict_field(std::slice::from_ref(entries.as_ref()), dict_id)
                {
                    return Some(found);
                }
            }
            ArrowType::Union { children, .. } => {
                if let Some(found) = find_dict_field(children, dict_id) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn emit_batch(
    walker: &mut Walker,
    address: &Path,
    header: &str,
    fields: &[ArrowField],
    batch: &Batch<'_>,
    dicts: &HashMap<i64, Vec<Zeroizing<String>>>,
    line: &mut u32,
    chunk: &mut Zeroizing<String>,
    first_line: &mut u32,
    binary_skipped: &mut bool,
    attachments: &mut Vec<(PathBuf, Zeroizing<Vec<u8>>)>,
    attachment_bytes_left: &mut u64,
    max_attachments: usize,
    attachments_capped: &mut Option<Reason>,
) -> Result<(), Reason> {
    let nrows = batch.nodes.first().map(|_| {
        // RecordBatch.length is validated via individual field nodes.
        0usize
    });
    let _ = nrows;
    let mut node_idx = 0usize;
    let mut buf_idx = 0usize;
    let mut var_idx = 0usize;
    let mut decoded = Vec::with_capacity(fields.len());
    for field in fields {
        decoded.push(decode_field(
            walker,
            field,
            batch,
            &mut node_idx,
            &mut buf_idx,
            &mut var_idx,
            dicts,
            0,
        )?);
    }
    let row_count = decoded
        .first()
        .map(|c| c.raw_blobs.as_ref().map_or(c.values.len(), Vec::len))
        .unwrap_or(0);
    for r in 0..row_count {
        let row_start = chunk.len();
        *line = line.saturating_add(1);
        let cur_line = *line;
        for (ci, col) in decoded.iter().enumerate() {
            if ci > 0 {
                chunk.push('\t');
            }
            let col_num = ci + 1;
            let mut blob = |raw: &[u8], text: &mut String| {
                if is_container(Path::new("blob"), raw) {
                    if attachments_capped.is_some() {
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
                    let name = format!("row-{cur_line}-column-{col_num}");
                    attachments.push((join(address, &name), Zeroizing::new(raw.to_vec())));
                } else if !raw.contains(&0)
                    && let Ok(s) = std::str::from_utf8(raw)
                {
                    push_sanitized(text, s);
                } else if !raw.is_empty() {
                    *binary_skipped = true;
                }
            };
            col.format_row(r, chunk, &mut blob);
        }
        chunk.push('\n');
        let cost = (chunk.len() - row_start).max(ROW_COST);
        walker.charge(cost)?;
        if chunk.len() >= CHUNK_BYTES {
            let text = std::mem::take(&mut **chunk);
            walker.rows(address.to_path_buf(), text, Some(header), *first_line);
            *first_line = cur_line.saturating_add(1);
        }
    }
    Ok(())
}

fn read_ipc_message<'a>(bytes: &'a [u8], offset: usize) -> Result<(Table<'a>, usize), Reason> {
    let mut at = offset;
    let first = Fb::new(bytes).u32_at(at).ok_or("corrupt")?;
    at += 4;
    let meta_len = if first == CONTINUATION {
        let len = Fb::new(bytes).u32_at(at).ok_or("corrupt")? as usize;
        at += 4;
        len
    } else {
        first as usize
    };
    if meta_len == 0 {
        return Err("corrupt");
    }
    if meta_len > MAX_METADATA_BYTES {
        return Err("limit_size");
    }
    let meta_end = at.checked_add(meta_len).ok_or("corrupt")?;
    let meta_buf = bytes.get(at..meta_end).ok_or("corrupt")?;
    let msg = Fb::new(meta_buf).root_table()?;
    Ok((msg, meta_end))
}

fn apply_dict_batch(
    walker: &mut Walker,
    fields: &[ArrowField],
    dict_tbl: Table<'_>,
    body: &[u8],
    dicts: &mut HashMap<i64, Vec<Zeroizing<String>>>,
) -> Result<(), Reason> {
    let id = dict_tbl.i64(0, 0);
    let data_tbl = dict_tbl.table(1)?.ok_or("corrupt")?;
    let is_delta = dict_tbl.bool(2, false);
    let batch = Batch::parse(data_tbl, body)?;
    let value_field = match find_dict_field(fields, id) {
        Some(f) => ArrowField {
            dict_id: None,
            ..f.clone()
        },
        None => ArrowField {
            name: String::new(),
            ty: ArrowType::Utf8,
            dict_id: None,
            dict_index_bits: 32,
            dict_index_signed: true,
        },
    };
    let mut node_idx = 0usize;
    let mut buf_idx = 0usize;
    let mut var_idx = 0usize;
    let col = decode_field(
        walker,
        &value_field,
        &batch,
        &mut node_idx,
        &mut buf_idx,
        &mut var_idx,
        dicts,
        0,
    )?;
    let vals: Vec<Zeroizing<String>> = if let Some(blobs) = col.raw_blobs {
        blobs
            .into_iter()
            .map(|b| Zeroizing::new(String::from_utf8_lossy(&b).into_owned()))
            .collect()
    } else {
        col.values
    };
    if is_delta {
        dicts.entry(id).or_default().extend(vals);
    } else {
        dicts.insert(id, vals);
    }
    Ok(())
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    if bytes.starts_with(ARROW_FILE_MAGIC) {
        read_arrow_file(walker, path, bytes, depth);
    } else if bytes.starts_with(FEATHER_V1_MAGIC) {
        read_feather_v1(walker, path, bytes);
    } else {
        read_arrow_stream(walker, path, bytes, depth);
    }
}

fn read_arrow_file(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    if bytes.len() < 18 || !bytes.ends_with(ARROW_MAGIC) {
        walker.skip(path, "corrupt");
        return;
    }
    let fl_pos = bytes.len() - ARROW_MAGIC.len() - 4;
    let footer_len = Fb::new(bytes).i32_at(fl_pos).unwrap_or(-1);
    if footer_len <= 0 {
        walker.skip(path, "corrupt");
        return;
    }
    let footer_len = footer_len as usize;
    if footer_len > MAX_METADATA_BYTES {
        walker.skip(path, "limit_size");
        return;
    }
    let Some(footer_start) = fl_pos.checked_sub(footer_len) else {
        walker.skip(path, "corrupt");
        return;
    };
    let footer = match Fb::new(&bytes[footer_start..fl_pos]).root_table() {
        Ok(f) => f,
        Err(r) => {
            walker.skip(path, r);
            return;
        }
    };
    let schema_tbl = match footer.table(1) {
        Ok(Some(s)) => s,
        Ok(None) => {
            walker.skip(path, "corrupt");
            return;
        }
        Err(r) => {
            walker.skip(path, r);
            return;
        }
    };
    let fields = match parse_schema(schema_tbl) {
        Ok(f) => f,
        Err(r) => {
            walker.skip(path, r);
            return;
        }
    };

    let address = join(path, "rows");
    let header = fields
        .iter()
        .map(|f| f.name.replace(['\t', '\n', '\r', '\0'], " "))
        .collect::<Vec<_>>()
        .join("\t");
    let mut dicts: HashMap<i64, Vec<Zeroizing<String>>> = HashMap::new();
    let mut chunk = Zeroizing::new(String::new());
    let mut first_line = 1u32;
    let mut line = 0u32;
    let mut binary_skipped = false;
    let mut attachments: Vec<(PathBuf, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut attachment_bytes_left = walker.bytes_left;
    let max_attachments = walker.attachment_entries_left;
    let mut attachments_capped: Option<Reason> = None;

    // 1. Dictionary batches
    if let Ok(Some((start, len))) = footer.vector(2) {
        for i in 0..len {
            let p = match start.checked_add(i.saturating_mul(24)) {
                Some(p) => p,
                None => {
                    walker.skip(&address, "corrupt");
                    return;
                }
            };
            let fb = footer.fb();
            let (Some(off), Some(mlen), Some(blen)) =
                (fb.i64_at(p), fb.i32_at(p + 8), fb.i64_at(p + 16))
            else {
                walker.skip(&address, "corrupt");
                return;
            };
            let (Ok(off), Ok(mlen), Ok(blen)) = (
                usize::try_from(off),
                usize::try_from(mlen),
                usize::try_from(blen),
            ) else {
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body_start) = off.checked_add(mlen) else {
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body_end) = body_start.checked_add(blen) else {
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body) = bytes.get(body_start..body_end) else {
                walker.skip(&address, "corrupt");
                return;
            };
            let msg = match read_ipc_message(bytes, off) {
                Ok((m, _)) => m,
                Err(r) => {
                    walker.skip(&address, r);
                    return;
                }
            };
            if let Ok(Some(dt)) = msg.table(2)
                && let Err(r) = apply_dict_batch(walker, &fields, dt, body, &mut dicts)
            {
                walker.skip(&address, r);
                return;
            }
        }
    }

    // 2. Record batches
    if let Ok(Some((start, len))) = footer.vector(3) {
        for i in 0..len {
            let p = match start.checked_add(i.saturating_mul(24)) {
                Some(p) => p,
                None => break,
            };
            let fb = footer.fb();
            let (Some(off), Some(mlen), Some(blen)) =
                (fb.i64_at(p), fb.i32_at(p + 8), fb.i64_at(p + 16))
            else {
                walker.skip(&address, "corrupt");
                break;
            };
            let (Ok(off), Ok(mlen), Ok(blen)) = (
                usize::try_from(off),
                usize::try_from(mlen),
                usize::try_from(blen),
            ) else {
                walker.skip(&address, "corrupt");
                break;
            };
            let Some(body_start) = off.checked_add(mlen) else {
                walker.skip(&address, "corrupt");
                break;
            };
            let Some(body_end) = body_start.checked_add(blen) else {
                walker.skip(&address, "corrupt");
                break;
            };
            let Some(body) = bytes.get(body_start..body_end) else {
                walker.skip(&address, "corrupt");
                break;
            };
            let msg = match read_ipc_message(bytes, off) {
                Ok((m, _)) => m,
                Err(r) => {
                    walker.skip(&address, r);
                    break;
                }
            };
            let rb_tbl = match msg.table(2) {
                Ok(Some(t)) => t,
                _ => {
                    walker.skip(&address, "corrupt");
                    break;
                }
            };
            let batch = match Batch::parse(rb_tbl, body) {
                Ok(b) => b,
                Err(r) => {
                    walker.skip(&address, r);
                    break;
                }
            };
            if let Err(r) = emit_batch(
                walker,
                &address,
                &header,
                &fields,
                &batch,
                &dicts,
                &mut line,
                &mut chunk,
                &mut first_line,
                &mut binary_skipped,
                &mut attachments,
                &mut attachment_bytes_left,
                max_attachments,
                &mut attachments_capped,
            ) {
                if !chunk.is_empty() {
                    let text = std::mem::take(&mut *chunk);
                    walker.rows(address.clone(), text, Some(&header), first_line);
                }
                walker.skip(&address, r);
                return;
            }
        }
    }

    if !chunk.is_empty() {
        let text = std::mem::take(&mut *chunk);
        walker.rows(address.clone(), text, Some(&header), first_line);
    }
    if binary_skipped {
        walker.skip(&address, "binary");
    }
    for (att_path, data) in attachments {
        if !walker.open_attachment(path, att_path, data, depth) {
            break;
        }
    }
    if let Some(reason) = attachments_capped
        && !walker.attachment_exhausted
    {
        if matches!(reason, "limit_size" | "limit_entries") {
            walker.attachment_exhausted = true;
        }
        walker.note_skipped(path, reason);
    }
}

fn read_arrow_stream(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    let address = join(path, "rows");
    let mut at = 0usize;
    let mut fields: Vec<ArrowField> = Vec::new();
    let mut header = String::new();
    let mut dicts: HashMap<i64, Vec<Zeroizing<String>>> = HashMap::new();
    let mut chunk = Zeroizing::new(String::new());
    let mut first_line = 1u32;
    let mut line = 0u32;
    let mut binary_skipped = false;
    let mut attachments: Vec<(PathBuf, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut attachment_bytes_left = walker.bytes_left;
    let max_attachments = walker.attachment_entries_left;
    let mut attachments_capped: Option<Reason> = None;

    while at + 4 <= bytes.len() {
        let first = Fb::new(bytes).u32_at(at).unwrap_or(0);
        if first == CONTINUATION {
            if at + 8 > bytes.len() {
                break;
            }
            if Fb::new(bytes).u32_at(at + 4).unwrap_or(0) == 0 {
                break;
            }
        } else if first == 0 {
            break;
        }
        let (msg, body_start) = match read_ipc_message(bytes, at) {
            Ok(m) => m,
            Err(r) => {
                if !chunk.is_empty() {
                    let text = std::mem::take(&mut *chunk);
                    walker.rows(address.clone(), text, Some(&header), first_line);
                }
                walker.skip(&address, r);
                return;
            }
        };
        let header_type = msg.u8(1, 0);
        let body_len = match usize::try_from(msg.i64(3, 0)) {
            Ok(n) => n,
            Err(_) => {
                walker.skip(&address, "corrupt");
                break;
            }
        };
        let Some(body_end) = body_start.checked_add(body_len) else {
            walker.skip(&address, "corrupt");
            break;
        };
        let Some(body) = bytes.get(body_start..body_end) else {
            walker.skip(&address, "corrupt");
            break;
        };
        at = body_end;
        match header_type {
            1 => {
                // Schema
                if let Ok(Some(st)) = msg.table(2) {
                    match parse_schema(st) {
                        Ok(f) => {
                            header = f
                                .iter()
                                .map(|col| col.name.replace(['\t', '\n', '\r', '\0'], " "))
                                .collect::<Vec<_>>()
                                .join("\t");
                            fields = f;
                        }
                        Err(r) => {
                            walker.skip(&address, r);
                            return;
                        }
                    }
                }
            }
            2 => {
                // DictionaryBatch
                if let Ok(Some(dt)) = msg.table(2)
                    && let Err(r) = apply_dict_batch(walker, &fields, dt, body, &mut dicts)
                {
                    walker.skip(&address, r);
                    return;
                }
            }
            3 => {
                // RecordBatch
                if let Ok(Some(rt)) = msg.table(2) {
                    let batch = match Batch::parse(rt, body) {
                        Ok(b) => b,
                        Err(r) => {
                            walker.skip(&address, r);
                            break;
                        }
                    };
                    if let Err(r) = emit_batch(
                        walker,
                        &address,
                        &header,
                        &fields,
                        &batch,
                        &dicts,
                        &mut line,
                        &mut chunk,
                        &mut first_line,
                        &mut binary_skipped,
                        &mut attachments,
                        &mut attachment_bytes_left,
                        max_attachments,
                        &mut attachments_capped,
                    ) {
                        if !chunk.is_empty() {
                            let text = std::mem::take(&mut *chunk);
                            walker.rows(address.clone(), text, Some(&header), first_line);
                        }
                        walker.skip(&address, r);
                        return;
                    }
                }
            }
            _ => {}
        }
    }

    if !chunk.is_empty() {
        let text = std::mem::take(&mut *chunk);
        walker.rows(address.clone(), text, Some(&header), first_line);
    }
    if binary_skipped {
        walker.skip(&address, "binary");
    }
    for (att_path, data) in attachments {
        if !walker.open_attachment(path, att_path, data, depth) {
            break;
        }
    }
    if let Some(reason) = attachments_capped
        && !walker.attachment_exhausted
    {
        if matches!(reason, "limit_size" | "limit_entries") {
            walker.attachment_exhausted = true;
        }
        walker.note_skipped(path, reason);
    }
}

// --- Feather v1 (CTable) ---

fn read_feather_v1(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    if bytes.len() < 12 || !bytes.ends_with(FEATHER_V1_MAGIC) {
        walker.skip(path, "corrupt");
        return;
    }
    let meta_len_pos = bytes.len() - FEATHER_V1_MAGIC.len() - 4;
    let meta_len = Fb::new(bytes).u32_at(meta_len_pos).unwrap_or(0) as usize;
    if meta_len == 0 || meta_len > MAX_METADATA_BYTES {
        walker.skip(path, "corrupt");
        return;
    }
    let Some(meta_start) = meta_len_pos.checked_sub(meta_len) else {
        walker.skip(path, "corrupt");
        return;
    };
    let ctable = match Fb::new(&bytes[meta_start..meta_len_pos]).root_table() {
        Ok(t) => t,
        Err(r) => {
            walker.skip(path, r);
            return;
        }
    };
    let num_rows = match usize::try_from(ctable.i64(1, 0)) {
        Ok(n) => n,
        Err(_) => {
            walker.skip(path, "corrupt");
            return;
        }
    };
    let Some((_, num_cols)) = ctable.vector(2).ok().flatten() else {
        walker.skip(path, "corrupt");
        return;
    };
    if num_cols > MAX_COLUMNS {
        walker.skip(path, "unsupported");
        return;
    }

    let mut names = Vec::with_capacity(num_cols);
    let mut cols: Vec<Vec<Zeroizing<String>>> = Vec::with_capacity(num_cols);
    for ci in 0..num_cols {
        let Ok(Some(col_tbl)) = ctable.vector_table(2, ci) else {
            walker.skip(path, "corrupt");
            return;
        };
        let name = col_tbl.string(0).ok().flatten().unwrap_or("").to_string();
        names.push(name);
        let Ok(Some(arr)) = col_tbl.table(1) else {
            walker.skip(path, "corrupt");
            return;
        };
        let vtype = arr.u8(0, 0);
        let offset = match usize::try_from(arr.i64(2, 0)) {
            Ok(n) => n,
            Err(_) => {
                walker.skip(path, "corrupt");
                return;
            }
        };
        let length = match usize::try_from(arr.i64(3, 0)) {
            Ok(n) => n,
            Err(_) => {
                walker.skip(path, "corrupt");
                return;
            }
        };
        let null_count = arr.i64(4, 0);
        let total_bytes = match usize::try_from(arr.i64(5, 0)) {
            Ok(n) => n,
            Err(_) => {
                walker.skip(path, "corrupt");
                return;
            }
        };
        let Some(end) = offset.checked_add(total_bytes) else {
            walker.skip(path, "corrupt");
            return;
        };
        let Some(slice) = bytes.get(offset..end) else {
            walker.skip(path, "corrupt");
            return;
        };
        let null_bytes = if null_count > 0 {
            length.div_ceil(8).next_multiple_of(8)
        } else {
            0
        };
        let data = slice.get(null_bytes..).unwrap_or(&[]);
        let validity = if null_count > 0 {
            decode_validity(&slice[..null_bytes.min(slice.len())], length)
        } else {
            None
        };

        let mut col_vals = Vec::with_capacity(length.min(4096));
        match vtype {
            0 => {
                // BOOL
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else {
                        let b = data.get(i / 8).copied().unwrap_or(0);
                        let bit = (b >> (i % 8)) & 1 != 0;
                        col_vals.push(Zeroizing::new(
                            if bit { "true" } else { "false" }.to_string(),
                        ));
                    }
                }
            }
            1..=8 => {
                let (bw, signed) = match vtype {
                    1 => (8, true),
                    2 => (16, true),
                    3 => (32, true),
                    4 => (64, true),
                    5 => (8, false),
                    6 => (16, false),
                    7 => (32, false),
                    _ => (64, false),
                };
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else {
                        let v = read_int_at(data, i, bw, signed).unwrap_or(0);
                        col_vals.push(Zeroizing::new(v.to_string()));
                    }
                }
            }
            9 => {
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(b) = data.get(i * 4..i * 4 + 4) {
                        col_vals.push(Zeroizing::new(format!(
                            "{}",
                            f32::from_le_bytes([b[0], b[1], b[2], b[3]])
                        )));
                    } else {
                        col_vals.push(Zeroizing::new(String::new()));
                    }
                }
            }
            10 => {
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(b) = data.get(i * 8..i * 8 + 8) {
                        col_vals.push(Zeroizing::new(format!(
                            "{}",
                            f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                        )));
                    } else {
                        col_vals.push(Zeroizing::new(String::new()));
                    }
                }
            }
            11 | 12 | 17 | 18 => {
                // UTF8, BINARY, LARGE_UTF8, LARGE_BINARY
                let large = matches!(vtype, 17 | 18);
                let off_w = if large { 8 } else { 4 };
                let off_bytes = (length + 1).saturating_mul(off_w).next_multiple_of(8);
                let obuf = data.get(..off_bytes).unwrap_or(&[]);
                let dbuf = data.get(off_bytes..).unwrap_or(&[]);
                let bits = if large { 64 } else { 32 };
                let mut prev = read_int_at(obuf, 0, bits, true).unwrap_or(0) as usize;
                for i in 0..length {
                    let next =
                        read_int_at(obuf, i + 1, bits, true).unwrap_or(prev as i128) as usize;
                    if validity.as_ref().is_some_and(|v| !v[i]) || next < prev {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(raw) = dbuf.get(prev..next) {
                        col_vals.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
                    } else {
                        col_vals.push(Zeroizing::new(String::new()));
                    }
                    prev = next.max(prev);
                }
            }
            13 => {
                // CATEGORY: read levels from CategoryMetadata (metadata_type == 1)
                let mut levels: Vec<Zeroizing<String>> = Vec::new();
                if col_tbl.u8(2, 0) == 1
                    && let Ok(Some(meta)) = col_tbl.table(3)
                    && let Ok(Some(larr)) = meta.table(0)
                    && let (Ok(loff), Ok(llen), Ok(ltot)) = (
                        usize::try_from(larr.i64(2, 0)),
                        usize::try_from(larr.i64(3, 0)),
                        usize::try_from(larr.i64(5, 0)),
                    )
                    && let Some(lend) = loff.checked_add(ltot)
                    && let Some(lslice) = bytes.get(loff..lend)
                {
                    let off_bytes = (llen + 1).saturating_mul(4).next_multiple_of(8);
                    let lobuf = lslice.get(..off_bytes).unwrap_or(&[]);
                    let ldbuf = lslice.get(off_bytes..).unwrap_or(&[]);
                    let mut prev = read_int_at(lobuf, 0, 32, true).unwrap_or(0) as usize;
                    for i in 0..llen {
                        let next =
                            read_int_at(lobuf, i + 1, 32, true).unwrap_or(prev as i128) as usize;
                        if next >= prev
                            && let Some(raw) = ldbuf.get(prev..next)
                        {
                            levels.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
                        } else {
                            levels.push(Zeroizing::new(String::new()));
                        }
                        prev = next.max(prev);
                    }
                }
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else {
                        let idx = read_int_at(data, i, 32, true).unwrap_or(-1);
                        let val = usize::try_from(idx)
                            .ok()
                            .and_then(|u| levels.get(u))
                            .cloned()
                            .unwrap_or_default();
                        col_vals.push(val);
                    }
                }
            }
            _ => {
                for _ in 0..length {
                    col_vals.push(Zeroizing::new(String::new()));
                }
            }
        }
        cols.push(col_vals);
    }

    let address = join(path, "rows");
    let header = names
        .iter()
        .map(|n| n.replace(['\t', '\n', '\r', '\0'], " "))
        .collect::<Vec<_>>()
        .join("\t");
    let mut chunk = Zeroizing::new(String::new());
    let mut first_line = 1u32;
    let mut line = 0u32;
    for r in 0..num_rows {
        let row_start = chunk.len();
        line = line.saturating_add(1);
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0 {
                chunk.push('\t');
            }
            if let Some(s) = col.get(r) {
                push_sanitized(&mut chunk, s);
            }
        }
        chunk.push('\n');
        let cost = (chunk.len() - row_start).max(ROW_COST);
        if let Err(reason) = walker.charge(cost) {
            if !chunk.is_empty() {
                let text = std::mem::take(&mut *chunk);
                walker.rows(address.clone(), text, Some(&header), first_line);
            }
            walker.skip(&address, reason);
            return;
        }
        if chunk.len() >= CHUNK_BYTES {
            let text = std::mem::take(&mut *chunk);
            walker.rows(address.clone(), text, Some(&header), first_line);
            first_line = line.saturating_add(1);
        }
    }
    if !chunk.is_empty() {
        let text = std::mem::take(&mut *chunk);
        walker.rows(address, text, Some(&header), first_line);
    }
}
