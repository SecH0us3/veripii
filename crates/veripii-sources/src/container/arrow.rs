//! Apache Arrow IPC (File / Stream) and Feather v1/v2 extractor, pure-Rust and in-memory.
//!
//! Includes a minimal bounds-checked FlatBuffers reader, `LZ4_FRAME` and `ZSTD`
//! body decompression, dictionary (`isDelta`) support preserving raw binary
//! blobs, `Utf8View` / `BinaryView`, `Duration` / `HalfFloat` / `Decimal32/64/128`,
//! nested types with attachment extraction, and Feather v1 `CTable` decoding
//! (including `CategoryMetadata` on integer columns).

use std::collections::HashMap;
use std::io::Read as _;
use std::path::Path;

use zeroize::Zeroizing;

use super::datalake::{AttachmentCollector, MAX_DECIMAL_SCALE, RowBudget, VALUE_COST};
use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, join};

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

/// Pure-Rust IEEE 754 binary16 (half-precision float) to `f32`.
fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits >> 15) as u32) << 31;
    let exp = (bits >> 10) & 0x1F;
    let frac = (bits & 0x03FF) as u32;
    let out_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let mut f = frac;
            let mut e = -1i32;
            while (f & 0x0400) == 0 {
                f <<= 1;
                e -= 1;
            }
            f &= 0x03FF;
            let exp32 = ((e + 127 - 15 + 1) as u32) << 23;
            sign | exp32 | (f << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (frac << 13)
    } else {
        let exp32 = ((exp as u32) + 127 - 15) << 23;
        sign | exp32 | (frac << 13)
    };
    f32::from_bits(out_bits)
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
    Duration {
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
    /// Known layout types we do not format as text, keeping buffer/node cursors aligned.
    Unsupported {
        own_buffers: usize,
        children: Vec<ArrowField>,
    },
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
            // FlatBuffers default for FloatingPoint.precision is 0 (HALF).
            let precision = type_tbl.map(|tt| tt.i16(0, 0)).unwrap_or(0);
            ArrowType::Float { precision }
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
        11 => ArrowType::Unsupported {
            own_buffers: 2,
            children: Vec::new(),
        },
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
        18 => {
            let unit = type_tbl.map(|tt| tt.i16(0, 0)).unwrap_or(0);
            ArrowType::Duration { unit }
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
        22 => {
            // RunEndEncoded has NO buffers of its own (only 2 child arrays: run_ends, values).
            ArrowType::Unsupported {
                own_buffers: 0,
                children: parse_children()?,
            }
        }
        23 => ArrowType::BinaryView,
        24 => ArrowType::Utf8View,
        25 | 26 => {
            // ListView / LargeListView: 3 buffers (validity, offsets, sizes) + 1 child.
            ArrowType::Unsupported {
                own_buffers: 3,
                children: parse_children()?,
            }
        }
        _ => ArrowType::Unsupported {
            own_buffers: 2,
            children: parse_children()?,
        },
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

    fn read_buffer(
        &self,
        budget: &mut RowBudget<'_>,
        idx: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Reason> {
        let range = *self.buffers.get(idx).ok_or("corrupt")?;
        let end = range.offset.checked_add(range.length).ok_or("corrupt")?;
        let raw = self.body.get(range.offset..end).ok_or("corrupt")?;
        if raw.is_empty() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let Some(codec) = self.compression else {
            budget.charge(raw.len())?;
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
            budget.charge(payload.len())?;
            return Ok(Zeroizing::new(payload.to_vec()));
        }
        if uncomp_len < 0 {
            return Err("corrupt");
        }
        // Ratio limit (100:1, floor 10 MiB) applies strictly to compressed stream decompression.
        let packed = payload.len() as u64;
        let by_ratio = packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES);
        let allowed = by_ratio.min(budget.bytes_left());
        if (uncomp_len as u64) > allowed {
            return Err(if allowed == budget.bytes_left() {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        let mut out = Zeroizing::new(Vec::new());
        match codec {
            0 => {
                let mut dec = lz4_flex::frame::FrameDecoder::new(payload).take(allowed + 1);
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
            }
            1 => {
                let mut dec = crate::image::ZstdFrames::new(payload).take(allowed + 1);
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
            }
            _ => return Err("unsupported"),
        }
        if (out.len() as u64) > allowed {
            return Err(if allowed == budget.bytes_left() {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        budget.charge(out.len())?;
        Ok(out)
    }
}

enum DictValues {
    Strings(Vec<Zeroizing<String>>),
    Blobs(Vec<Zeroizing<Vec<u8>>>),
}

impl DictValues {
    fn extend(&mut self, other: DictValues) {
        match (self, other) {
            (DictValues::Strings(a), DictValues::Strings(b)) => a.extend(b),
            (DictValues::Blobs(a), DictValues::Blobs(b)) => a.extend(b),
            (DictValues::Strings(a), DictValues::Blobs(b)) => {
                a.extend(
                    b.into_iter()
                        .map(|raw| Zeroizing::new(String::from_utf8_lossy(&raw).into_owned())),
                );
            }
            (DictValues::Blobs(a), DictValues::Strings(b)) => {
                a.extend(b.into_iter().map(|s| Zeroizing::new(s.as_bytes().to_vec())));
            }
        }
    }
}

enum ColKind {
    Strings(Vec<Zeroizing<String>>),
    Bools(Vec<bool>),
    Blobs(Vec<Zeroizing<Vec<u8>>>),
    /// Dictionary reference: indices stay small without cloning large strings/blobs.
    Dict {
        dict_id: i64,
        indices: Vec<Option<usize>>,
    },
    Empty(usize),
}

struct DecodedCol {
    validity: Option<Vec<bool>>,
    kind: ColKind,
}

impl DecodedCol {
    fn len(&self) -> usize {
        match &self.kind {
            ColKind::Strings(v) => v.len(),
            ColKind::Bools(v) => v.len(),
            ColKind::Blobs(v) => v.len(),
            ColKind::Dict { indices, .. } => indices.len(),
            ColKind::Empty(n) => *n,
        }
    }

    fn is_valid(&self, row: usize) -> bool {
        self.validity
            .as_ref()
            .is_none_or(|v| v.get(row).copied().unwrap_or(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn format_row(
        &self,
        row: usize,
        dicts: &HashMap<i64, DictValues>,
        budget: &mut RowBudget<'_>,
        attachments: &mut AttachmentCollector,
        address: &Path,
        line: u32,
        col_num: usize,
        out: &mut String,
    ) -> Result<(), Reason> {
        if !self.is_valid(row) {
            return Ok(());
        }
        match &self.kind {
            ColKind::Strings(v) => {
                if let Some(s) = v.get(row) {
                    budget.push_sanitized(out, s)?;
                }
            }
            ColKind::Bools(v) => {
                if let Some(&b) = v.get(row) {
                    budget.push_str(out, if b { "true" } else { "false" })?;
                }
            }
            ColKind::Blobs(v) => {
                if let Some(raw) = v.get(row) {
                    attachments.handle_blob(budget, address, line, col_num, raw, out)?;
                }
            }
            ColKind::Dict { dict_id, indices } => {
                if let Some(Some(idx)) = indices.get(row)
                    && let Some(dv) = dicts.get(dict_id)
                {
                    match dv {
                        DictValues::Strings(v) => {
                            if let Some(s) = v.get(*idx) {
                                budget.push_sanitized(out, s)?;
                            }
                        }
                        DictValues::Blobs(v) => {
                            if let Some(raw) = v.get(*idx) {
                                attachments
                                    .handle_blob(budget, address, line, col_num, raw, out)?;
                            }
                        }
                    }
                }
            }
            ColKind::Empty(_) => {}
        }
        Ok(())
    }
}

fn decode_validity(
    buf: &[u8],
    len: usize,
    budget: &mut RowBudget<'_>,
) -> Result<Option<Vec<bool>>, Reason> {
    if buf.is_empty() {
        return Ok(None);
    }
    budget.charge_elements(len, 1)?;
    let mut out = Vec::with_capacity(len.min(4096));
    for i in 0..len {
        let byte = buf.get(i / 8).copied().unwrap_or(0);
        out.push((byte >> (i % 8)) & 1 != 0);
    }
    Ok(Some(out))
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

fn skip_unsupported_field(
    field: &ArrowField,
    batch: &Batch<'_>,
    node_idx: &mut usize,
    buf_idx: &mut usize,
    var_idx: &mut usize,
    depth: usize,
) -> Result<(), Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("unsupported");
    }
    if *node_idx >= batch.nodes.len() {
        return Err("corrupt");
    }
    *node_idx += 1;
    let own = match &field.ty {
        ArrowType::Null => 0,
        ArrowType::Unsupported { own_buffers, .. } => *own_buffers,
        ArrowType::Utf8 | ArrowType::LargeUtf8 | ArrowType::Binary | ArrowType::LargeBinary => 3,
        ArrowType::Utf8View | ArrowType::BinaryView => {
            let n_var = batch.variadic_counts.get(*var_idx).copied().unwrap_or(0);
            *var_idx += 1;
            2usize.saturating_add(n_var)
        }
        ArrowType::Struct { .. } | ArrowType::FixedSizeList { .. } => 1,
        ArrowType::Union { mode, .. } => {
            if *mode == 1 {
                2
            } else {
                1
            }
        }
        _ => 2,
    };
    *buf_idx = buf_idx.checked_add(own).ok_or("corrupt")?;
    if *buf_idx > batch.buffers.len() {
        return Err("corrupt");
    }
    match &field.ty {
        ArrowType::Unsupported { children, .. }
        | ArrowType::Struct { children }
        | ArrowType::Union { children, .. } => {
            for c in children {
                skip_unsupported_field(c, batch, node_idx, buf_idx, var_idx, depth + 1)?;
            }
        }
        ArrowType::List { child }
        | ArrowType::LargeList { child }
        | ArrowType::FixedSizeList { child, .. } => {
            skip_unsupported_field(child, batch, node_idx, buf_idx, var_idx, depth + 1)?;
        }
        ArrowType::Map { entries } => {
            skip_unsupported_field(entries, batch, node_idx, buf_idx, var_idx, depth + 1)?;
        }
        _ => {}
    }
    Ok(())
}

struct DecodeState<'a> {
    node_idx: usize,
    buf_idx: usize,
    var_idx: usize,
    dicts: &'a HashMap<i64, DictValues>,
    attachments: &'a mut AttachmentCollector,
    address: &'a Path,
    line_base: u32,
    col_num: usize,
    unsupported_skipped: bool,
}

fn decode_field(
    budget: &mut RowBudget<'_>,
    field: &ArrowField,
    batch: &Batch<'_>,
    st: &mut DecodeState<'_>,
    depth: usize,
) -> Result<DecodedCol, Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("unsupported");
    }
    let node = *batch.nodes.get(st.node_idx).ok_or("corrupt")?;
    st.node_idx += 1;
    let len = node.length;

    // Pre-charge declared node length against the 512 MiB unpacked budget.
    // `Null` and compact `Bool` (`Vec<bool>`) cost 1 byte per element in memory.
    let elem_cost = match &field.ty {
        ArrowType::Null | ArrowType::Bool => 1,
        _ => VALUE_COST,
    };
    budget.charge_elements(len, elem_cost)?;

    if let Some(dict_id) = field.dict_id {
        let vbuf = batch.read_buffer(budget, st.buf_idx)?;
        st.buf_idx += 1;
        let ibuf = batch.read_buffer(budget, st.buf_idx)?;
        st.buf_idx += 1;
        let validity = decode_validity(&vbuf, len, budget)?;
        let mut indices = Vec::with_capacity(len.min(4096));
        for i in 0..len {
            if validity.as_ref().is_some_and(|v| !v[i]) {
                indices.push(None);
                continue;
            }
            let idx = read_int_at(&ibuf, i, field.dict_index_bits, field.dict_index_signed)?;
            indices.push(usize::try_from(idx).ok());
        }
        return Ok(DecodedCol {
            validity,
            kind: ColKind::Dict { dict_id, indices },
        });
    }

    match &field.ty {
        ArrowType::Null => Ok(DecodedCol {
            validity: None,
            kind: ColKind::Empty(len),
        }),
        ArrowType::Bool => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            if dbuf.len() < len.div_ceil(8) {
                return Err("corrupt");
            }
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let b = dbuf[i / 8];
                values.push((b >> (i % 8)) & 1 != 0);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Bools(values),
            })
        }
        ArrowType::Int {
            bit_width,
            is_signed,
        } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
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
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Float { precision } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let s = match precision {
                    0 => {
                        let p = i.checked_mul(2).ok_or("corrupt")?;
                        let b = dbuf.get(p..p + 2).ok_or("corrupt")?;
                        format!("{}", f16_to_f32(u16::from_le_bytes([b[0], b[1]])))
                    }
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
                    _ => {
                        st.unsupported_skipped = true;
                        String::new()
                    }
                };
                values.push(Zeroizing::new(s));
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Decimal { scale, bit_width } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            if *scale < 0 || (*scale as usize) > MAX_DECIMAL_SCALE {
                st.unsupported_skipped = true;
                return Ok(DecodedCol {
                    validity,
                    kind: ColKind::Empty(len),
                });
            }
            let byte_w = match *bit_width {
                32 => 4usize,
                64 => 8usize,
                128 => 16usize,
                _ => {
                    st.unsupported_skipped = true;
                    return Ok(DecodedCol {
                        validity,
                        kind: ColKind::Empty(len),
                    });
                }
            };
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
                let v = match byte_w {
                    4 => i128::from(i32::from_le_bytes(raw.try_into().map_err(|_| "corrupt")?)),
                    8 => i128::from(i64::from_le_bytes(raw.try_into().map_err(|_| "corrupt")?)),
                    _ => i128::from_le_bytes(raw.try_into().map_err(|_| "corrupt")?),
                };
                let mut s = Zeroizing::new(String::new());
                budget.format_i128_decimal(v, *scale as usize, &mut s)?;
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Date { unit } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let mut s = Zeroizing::new(String::new());
                if *unit == 0 {
                    let days = read_int_at(&dbuf, i, 32, true)? as i64;
                    budget.format_date(days, &mut s)?;
                } else {
                    let ms = read_int_at(&dbuf, i, 64, true)? as i64;
                    budget.format_date(ms.div_euclid(86_400_000), &mut s)?;
                }
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Time { unit, bit_width } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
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
                budget.format_time_millis(ms, &mut s)?;
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Timestamp { unit } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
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
                budget.format_timestamp_millis(ms, &mut s)?;
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Duration { unit } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let suffix = match unit {
                0 => "s",
                1 => "ms",
                2 => "us",
                _ => "ns",
            };
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    values.push(Zeroizing::new(String::new()));
                    continue;
                }
                let v = read_int_at(&dbuf, i, 64, true)? as i64;
                values.push(Zeroizing::new(format!("{v}{suffix}")));
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Utf8 | ArrowType::Binary => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let obuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let is_bin = matches!(field.ty, ArrowType::Binary);
            decode_offset_var(budget, vbuf, obuf, dbuf, len, false, is_bin)
        }
        ArrowType::LargeUtf8 | ArrowType::LargeBinary => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let obuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let is_bin = matches!(field.ty, ArrowType::LargeBinary);
            decode_offset_var(budget, vbuf, obuf, dbuf, len, true, is_bin)
        }
        ArrowType::Utf8View | ArrowType::BinaryView => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let views = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let n_var = batch.variadic_counts.get(st.var_idx).copied().unwrap_or(0);
            st.var_idx += 1;
            let mut var_bufs = Vec::with_capacity(n_var.min(64));
            for _ in 0..n_var {
                var_bufs.push(batch.read_buffer(budget, st.buf_idx)?);
                st.buf_idx += 1;
            }
            let validity = decode_validity(&vbuf, len, budget)?;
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
                budget.charge(raw.len())?;
                if let Some(b) = blobs.as_mut() {
                    b.push(Zeroizing::new(raw.to_vec()));
                } else {
                    values.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
                }
            }
            Ok(DecodedCol {
                validity,
                kind: match blobs {
                    Some(b) => ColKind::Blobs(b),
                    None => ColKind::Strings(values),
                },
            })
        }
        ArrowType::FixedSizeBinary { byte_width } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let dbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let mut blobs = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                if validity.as_ref().is_some_and(|v| !v[i]) {
                    blobs.push(Zeroizing::new(Vec::new()));
                    continue;
                }
                let start = i.checked_mul(*byte_width).ok_or("corrupt")?;
                let end = start.checked_add(*byte_width).ok_or("corrupt")?;
                let raw = dbuf.get(start..end).ok_or("corrupt")?;
                budget.charge(raw.len())?;
                blobs.push(Zeroizing::new(raw.to_vec()));
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Blobs(blobs),
            })
        }
        ArrowType::Struct { children } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let mut decoded_children = Vec::with_capacity(children.len());
            for child in children {
                decoded_children.push(decode_field(budget, child, batch, st, depth + 1)?);
            }
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let row_line = st.line_base.saturating_add(i as u32 + 1);
                let mut s = Zeroizing::new(String::new());
                budget.push_char(&mut s, '{')?;
                for (ci, (child, dc)) in children.iter().zip(&decoded_children).enumerate() {
                    if ci > 0 {
                        budget.push_str(&mut s, ", ")?;
                    }
                    budget.push_sanitized(&mut s, &child.name)?;
                    budget.push_str(&mut s, ": ")?;
                    dc.format_row(
                        i,
                        st.dicts,
                        budget,
                        st.attachments,
                        st.address,
                        row_line,
                        st.col_num,
                        &mut s,
                    )?;
                }
                budget.push_char(&mut s, '}')?;
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::List { child } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let obuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let dc = decode_field(budget, child, batch, st, depth + 1)?;
            decode_list_col(budget, st, validity, obuf, &dc, len, false)
        }
        ArrowType::LargeList { child } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let obuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let dc = decode_field(budget, child, batch, st, depth + 1)?;
            decode_list_col(budget, st, validity, obuf, &dc, len, true)
        }
        ArrowType::FixedSizeList { child, list_size } => {
            let total = len.checked_mul(*list_size).ok_or("limit_size")?;
            budget.charge_elements(total, VALUE_COST)?;
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let dc = decode_field(budget, child, batch, st, depth + 1)?;
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let row_line = st.line_base.saturating_add(i as u32 + 1);
                let mut s = Zeroizing::new(String::new());
                budget.push_char(&mut s, '[')?;
                let base = i.checked_mul(*list_size).ok_or("corrupt")?;
                for j in 0..*list_size {
                    if j > 0 {
                        budget.push_str(&mut s, ", ")?;
                    }
                    dc.format_row(
                        base + j,
                        st.dicts,
                        budget,
                        st.attachments,
                        st.address,
                        row_line,
                        st.col_num,
                        &mut s,
                    )?;
                }
                budget.push_char(&mut s, ']')?;
                values.push(s);
            }
            Ok(DecodedCol {
                validity,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Map { entries } => {
            let vbuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let obuf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let validity = decode_validity(&vbuf, len, budget)?;
            let dc = decode_field(budget, entries, batch, st, depth + 1)?;
            decode_list_col(budget, st, validity, obuf, &dc, len, false)
        }
        ArrowType::Union {
            mode,
            type_ids,
            children,
        } => {
            let type_buf = batch.read_buffer(budget, st.buf_idx)?;
            st.buf_idx += 1;
            let off_buf = if *mode == 1 {
                let b = batch.read_buffer(budget, st.buf_idx)?;
                st.buf_idx += 1;
                Some(b)
            } else {
                None
            };
            let mut decoded_children = Vec::with_capacity(children.len());
            for child in children {
                decoded_children.push(decode_field(budget, child, batch, st, depth + 1)?);
            }
            let mut values = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let row_line = st.line_base.saturating_add(i as u32 + 1);
                let tid = i32::from(*type_buf.get(i).ok_or("corrupt")? as i8);
                let child_idx = type_ids.iter().position(|&id| id == tid).unwrap_or(0);
                let elem_idx = match &off_buf {
                    Some(ob) => {
                        usize::try_from(read_int_at(ob, i, 32, true)?).map_err(|_| "corrupt")?
                    }
                    None => i,
                };
                let mut s = Zeroizing::new(String::new());
                if let Some(dc) = decoded_children.get(child_idx) {
                    dc.format_row(
                        elem_idx,
                        st.dicts,
                        budget,
                        st.attachments,
                        st.address,
                        row_line,
                        st.col_num,
                        &mut s,
                    )?;
                }
                values.push(s);
            }
            Ok(DecodedCol {
                validity: None,
                kind: ColKind::Strings(values),
            })
        }
        ArrowType::Unsupported { .. } => {
            st.node_idx -= 1;
            st.unsupported_skipped = true;
            skip_unsupported_field(
                field,
                batch,
                &mut st.node_idx,
                &mut st.buf_idx,
                &mut st.var_idx,
                depth,
            )?;
            Ok(DecodedCol {
                validity: None,
                kind: ColKind::Empty(len),
            })
        }
    }
}

fn decode_offset_var(
    budget: &mut RowBudget<'_>,
    vbuf: Zeroizing<Vec<u8>>,
    obuf: Zeroizing<Vec<u8>>,
    dbuf: Zeroizing<Vec<u8>>,
    len: usize,
    large: bool,
    is_bin: bool,
) -> Result<DecodedCol, Reason> {
    let validity = decode_validity(&vbuf, len, budget)?;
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
        budget.charge(raw.len())?;
        if let Some(b) = blobs.as_mut() {
            b.push(Zeroizing::new(raw.to_vec()));
        } else {
            values.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
        }
    }
    Ok(DecodedCol {
        validity,
        kind: match blobs {
            Some(b) => ColKind::Blobs(b),
            None => ColKind::Strings(values),
        },
    })
}

fn decode_list_col(
    budget: &mut RowBudget<'_>,
    st: &mut DecodeState<'_>,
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
        let row_line = st.line_base.saturating_add(i as u32 + 1);
        let next =
            usize::try_from(read_int_at(&obuf, i + 1, bits, true)?).map_err(|_| "corrupt")?;
        if next < prev {
            return Err("corrupt");
        }
        let mut s = Zeroizing::new(String::new());
        budget.push_char(&mut s, '[')?;
        for j in prev..next {
            if j > prev {
                budget.push_str(&mut s, ", ")?;
            }
            child.format_row(
                j,
                st.dicts,
                budget,
                st.attachments,
                st.address,
                row_line,
                st.col_num,
                &mut s,
            )?;
        }
        budget.push_char(&mut s, ']')?;
        values.push(s);
        prev = next;
    }
    Ok(DecodedCol {
        validity,
        kind: ColKind::Strings(values),
    })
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

struct EmitCtx<'a> {
    address: &'a Path,
    header: String,
    line: u32,
    first_line: u32,
    chunk: Zeroizing<String>,
    unsupported_skipped: bool,
    attachments: AttachmentCollector,
}

impl EmitCtx<'_> {
    fn flush_rows(&mut self, walker: &mut Walker) {
        if !self.chunk.is_empty() {
            let text = std::mem::take(&mut *self.chunk);
            walker.rows(
                self.address.to_path_buf(),
                text,
                Some(&self.header),
                self.first_line,
            );
            self.first_line = self.line.saturating_add(1);
        }
    }
}

fn emit_batch(
    walker: &mut Walker,
    emit: &mut EmitCtx<'_>,
    fields: &[ArrowField],
    batch: &Batch<'_>,
    dicts: &HashMap<i64, DictValues>,
) -> Result<(), Reason> {
    let mut decoded = Vec::with_capacity(fields.len());
    let unsupported_skipped = {
        let mut st = DecodeState {
            node_idx: 0,
            buf_idx: 0,
            var_idx: 0,
            dicts,
            attachments: &mut emit.attachments,
            address: emit.address,
            line_base: emit.line,
            col_num: 0,
            unsupported_skipped: false,
        };
        let mut budget = RowBudget::new(&mut walker.bytes_left);
        for (ci, field) in fields.iter().enumerate() {
            st.col_num = ci + 1;
            decoded.push(decode_field(&mut budget, field, batch, &mut st, 0)?);
        }
        st.unsupported_skipped
    };
    if unsupported_skipped {
        emit.unsupported_skipped = true;
    }
    let row_count = decoded.first().map_or(0, DecodedCol::len);
    for r in 0..row_count {
        let row_start = emit.chunk.len();
        emit.line = emit.line.saturating_add(1);
        let cur_line = emit.line;
        let mut budget = RowBudget::new(&mut walker.bytes_left);
        for (ci, col) in decoded.iter().enumerate() {
            if ci > 0 {
                budget.push_char(&mut emit.chunk, '\t')?;
            }
            col.format_row(
                r,
                dicts,
                &mut budget,
                &mut emit.attachments,
                emit.address,
                cur_line,
                ci + 1,
                &mut emit.chunk,
            )?;
        }
        budget.push_char(&mut emit.chunk, '\n')?;
        let written = emit.chunk.len() - row_start;
        if written < ROW_COST {
            walker.charge(ROW_COST - written)?;
        }
        if emit.chunk.len() >= CHUNK_BYTES {
            emit.flush_rows(walker);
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
    attachments: &mut AttachmentCollector,
    address: &Path,
    fields: &[ArrowField],
    dict_tbl: Table<'_>,
    body: &[u8],
    dicts: &mut HashMap<i64, DictValues>,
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
    let col = {
        let mut st = DecodeState {
            node_idx: 0,
            buf_idx: 0,
            var_idx: 0,
            dicts,
            attachments,
            address,
            line_base: 0,
            col_num: 1,
            unsupported_skipped: false,
        };
        let mut budget = RowBudget::new(&mut walker.bytes_left);
        decode_field(&mut budget, &value_field, &batch, &mut st, 0)?
    };
    let vals = match col.kind {
        ColKind::Strings(v) => DictValues::Strings(v),
        ColKind::Blobs(b) => DictValues::Blobs(b),
        _ => DictValues::Strings(Vec::new()),
    };
    if is_delta {
        dicts
            .entry(id)
            .and_modify(|existing| existing.extend(DictValues::Strings(Vec::new())))
            .or_insert(DictValues::Strings(Vec::new()));
        if let Some(existing) = dicts.get_mut(&id) {
            existing.extend(vals);
        }
    } else {
        dicts.insert(id, vals);
    }
    Ok(())
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    if bytes.starts_with(ARROW_FILE_MAGIC) {
        read_arrow_file(walker, path, bytes, depth);
    } else if bytes.starts_with(FEATHER_V1_MAGIC) {
        read_feather_v1(walker, path, bytes, depth);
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
    let mut dicts: HashMap<i64, DictValues> = HashMap::new();
    let mut emit = EmitCtx {
        address: &address,
        header,
        line: 0,
        first_line: 1,
        chunk: Zeroizing::new(String::new()),
        unsupported_skipped: false,
        attachments: AttachmentCollector::new(walker),
    };

    let dict_vec = match footer.vector(2) {
        Ok(v) => v,
        Err(r) => {
            walker.skip(&address, r);
            return;
        }
    };
    if let Some((start, len)) = dict_vec {
        for i in 0..len {
            let Some(p) = start.checked_add(i.saturating_mul(24)) else {
                walker.skip(&address, "corrupt");
                return;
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
            let dt = match msg.table(2) {
                Ok(Some(t)) => t,
                _ => {
                    walker.skip(&address, "corrupt");
                    return;
                }
            };
            if let Err(r) = apply_dict_batch(
                walker,
                &mut emit.attachments,
                &address,
                &fields,
                dt,
                body,
                &mut dicts,
            ) {
                walker.skip(&address, r);
                return;
            }
        }
    }

    let rb_vec = match footer.vector(3) {
        Ok(v) => v,
        Err(r) => {
            walker.skip(&address, r);
            return;
        }
    };
    if let Some((start, len)) = rb_vec {
        for i in 0..len {
            let Some(p) = start.checked_add(i.saturating_mul(24)) else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let fb = footer.fb();
            let (Some(off), Some(mlen), Some(blen)) =
                (fb.i64_at(p), fb.i32_at(p + 8), fb.i64_at(p + 16))
            else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let (Ok(off), Ok(mlen), Ok(blen)) = (
                usize::try_from(off),
                usize::try_from(mlen),
                usize::try_from(blen),
            ) else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body_start) = off.checked_add(mlen) else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body_end) = body_start.checked_add(blen) else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let Some(body) = bytes.get(body_start..body_end) else {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            };
            let msg = match read_ipc_message(bytes, off) {
                Ok((m, _)) => m,
                Err(r) => {
                    emit.flush_rows(walker);
                    walker.skip(&address, r);
                    return;
                }
            };
            let rb_tbl = match msg.table(2) {
                Ok(Some(t)) => t,
                _ => {
                    emit.flush_rows(walker);
                    walker.skip(&address, "corrupt");
                    return;
                }
            };
            let batch = match Batch::parse(rb_tbl, body) {
                Ok(b) => b,
                Err(r) => {
                    emit.flush_rows(walker);
                    walker.skip(&address, r);
                    return;
                }
            };
            if let Err(r) = emit_batch(walker, &mut emit, &fields, &batch, &dicts) {
                emit.flush_rows(walker);
                walker.skip(&address, r);
                return;
            }
        }
    }

    emit.flush_rows(walker);
    if emit.unsupported_skipped {
        walker.note_skipped(&address, "unsupported");
    }
    emit.attachments.flush(walker, path, &address, depth);
}

fn read_arrow_stream(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    let address = join(path, "rows");
    let mut at = 0usize;
    let mut fields: Vec<ArrowField> = Vec::new();
    let mut dicts: HashMap<i64, DictValues> = HashMap::new();
    let mut emit = EmitCtx {
        address: &address,
        header: String::new(),
        line: 0,
        first_line: 1,
        chunk: Zeroizing::new(String::new()),
        unsupported_skipped: false,
        attachments: AttachmentCollector::new(walker),
    };
    let mut saw_eos = false;

    while at + 4 <= bytes.len() {
        let first = Fb::new(bytes).u32_at(at).unwrap_or(0);
        if first == CONTINUATION {
            if at + 8 > bytes.len() {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            }
            if Fb::new(bytes).u32_at(at + 4).unwrap_or(0) == 0 {
                saw_eos = true;
                break;
            }
        } else if first == 0 {
            saw_eos = true;
            break;
        }
        let (msg, body_start) = match read_ipc_message(bytes, at) {
            Ok(m) => m,
            Err(r) => {
                emit.flush_rows(walker);
                walker.skip(&address, r);
                return;
            }
        };
        let header_type = msg.u8(1, 0);
        let body_len = match usize::try_from(msg.i64(3, 0)) {
            Ok(n) => n,
            Err(_) => {
                emit.flush_rows(walker);
                walker.skip(&address, "corrupt");
                return;
            }
        };
        let Some(body_end) = body_start.checked_add(body_len) else {
            emit.flush_rows(walker);
            walker.skip(&address, "corrupt");
            return;
        };
        let Some(body) = bytes.get(body_start..body_end) else {
            emit.flush_rows(walker);
            walker.skip(&address, "corrupt");
            return;
        };
        at = body_end;
        match header_type {
            1 => {
                let st = match msg.table(2) {
                    Ok(Some(t)) => t,
                    _ => {
                        emit.flush_rows(walker);
                        walker.skip(&address, "corrupt");
                        return;
                    }
                };
                match parse_schema(st) {
                    Ok(f) => {
                        emit.flush_rows(walker);
                        emit.header = f
                            .iter()
                            .map(|col| col.name.replace(['\t', '\n', '\r', '\0'], " "))
                            .collect::<Vec<_>>()
                            .join("\t");
                        fields = f;
                    }
                    Err(r) => {
                        emit.flush_rows(walker);
                        walker.skip(&address, r);
                        return;
                    }
                }
            }
            2 => {
                let dt = match msg.table(2) {
                    Ok(Some(t)) => t,
                    _ => {
                        emit.flush_rows(walker);
                        walker.skip(&address, "corrupt");
                        return;
                    }
                };
                if let Err(r) = apply_dict_batch(
                    walker,
                    &mut emit.attachments,
                    &address,
                    &fields,
                    dt,
                    body,
                    &mut dicts,
                ) {
                    emit.flush_rows(walker);
                    walker.skip(&address, r);
                    return;
                }
            }
            3 => {
                let rt = match msg.table(2) {
                    Ok(Some(t)) => t,
                    _ => {
                        emit.flush_rows(walker);
                        walker.skip(&address, "corrupt");
                        return;
                    }
                };
                let batch = match Batch::parse(rt, body) {
                    Ok(b) => b,
                    Err(r) => {
                        emit.flush_rows(walker);
                        walker.skip(&address, r);
                        return;
                    }
                };
                if let Err(r) = emit_batch(walker, &mut emit, &fields, &batch, &dicts) {
                    emit.flush_rows(walker);
                    walker.skip(&address, r);
                    return;
                }
            }
            _ => {}
        }
    }

    emit.flush_rows(walker);
    // Flag trailing non-zero bytes after the last message (1..7 byte truncation).
    if !saw_eos && at < bytes.len() && bytes[at..].iter().any(|&b| b != 0) {
        walker.skip(&address, "corrupt");
        return;
    }
    if emit.unsupported_skipped {
        walker.note_skipped(&address, "unsupported");
    }
    emit.attachments.flush(walker, path, &address, depth);
}

// --- Feather v1 (CTable) ---

fn read_feather_v1_category_levels(
    col_tbl: Table<'_>,
    bytes: &[u8],
    budget: &mut RowBudget<'_>,
) -> Result<Option<Vec<Zeroizing<String>>>, Reason> {
    if col_tbl.u8(2, 0) != 1 {
        return Ok(None);
    }
    let Some(meta) = col_tbl.table(3)? else {
        return Err("corrupt");
    };
    let Some(larr) = meta.table(0)? else {
        return Err("corrupt");
    };
    let (Ok(loff), Ok(llen), Ok(ltot)) = (
        usize::try_from(larr.i64(2, 0)),
        usize::try_from(larr.i64(3, 0)),
        usize::try_from(larr.i64(5, 0)),
    ) else {
        return Err("corrupt");
    };
    let Some(lend) = loff.checked_add(ltot) else {
        return Err("corrupt");
    };
    let Some(lslice) = bytes.get(loff..lend) else {
        return Err("corrupt");
    };
    let off_bytes = (llen + 1).saturating_mul(4).next_multiple_of(8);
    let lobuf = lslice.get(..off_bytes).ok_or("corrupt")?;
    let ldbuf = lslice.get(off_bytes..).unwrap_or(&[]);
    let mut prev = usize::try_from(read_int_at(lobuf, 0, 32, true)?).map_err(|_| "corrupt")?;
    let mut levels = Vec::with_capacity(llen.min(4096));
    for i in 0..llen {
        let next = usize::try_from(read_int_at(lobuf, i + 1, 32, true)?).map_err(|_| "corrupt")?;
        if next < prev {
            return Err("corrupt");
        }
        let raw = ldbuf.get(prev..next).ok_or("corrupt")?;
        budget.charge(raw.len())?;
        levels.push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
        prev = next;
    }
    Ok(Some(levels))
}

fn read_feather_v1(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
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

    enum FeatherCol {
        Strings(Vec<Zeroizing<String>>),
        Bools {
            validity: Option<Vec<bool>>,
            values: Vec<bool>,
        },
        Category {
            levels: Vec<Zeroizing<String>>,
            indices: Vec<Option<usize>>,
        },
    }

    let address = join(path, "rows");
    let mut attachments = AttachmentCollector::new(walker);
    let mut names = Vec::with_capacity(num_cols);
    let mut cols: Vec<FeatherCol> = Vec::with_capacity(num_cols);
    let mut unsupported_skipped = false;

    for ci in 0..num_cols {
        let Ok(Some(col_tbl)) = ctable.vector_table(2, ci) else {
            walker.skip(path, "corrupt");
            return;
        };
        let name = match col_tbl.string(0) {
            Ok(Some(n)) => n.to_string(),
            Ok(None) => String::new(),
            Err(r) => {
                walker.skip(path, r);
                return;
            }
        };
        names.push(name);
        let Ok(Some(arr)) = col_tbl.table(1) else {
            walker.skip(path, "corrupt");
            return;
        };
        let vtype = arr.u8(0, 0);
        let (Ok(offset), Ok(length), Ok(total_bytes)) = (
            usize::try_from(arr.i64(2, 0)),
            usize::try_from(arr.i64(3, 0)),
            usize::try_from(arr.i64(5, 0)),
        ) else {
            walker.skip(path, "corrupt");
            return;
        };
        let null_count = arr.i64(4, 0);
        let Some(end) = offset.checked_add(total_bytes) else {
            walker.skip(path, "corrupt");
            return;
        };
        let Some(slice) = bytes.get(offset..end) else {
            walker.skip(path, "corrupt");
            return;
        };
        let mut budget = RowBudget::new(&mut walker.bytes_left);
        if let Err(r) = budget.charge_elements(length, if vtype == 0 { 1 } else { VALUE_COST }) {
            walker.skip(path, r);
            return;
        }
        let null_bytes = if null_count > 0 {
            length.div_ceil(8).next_multiple_of(8)
        } else {
            0
        };
        let data = slice.get(null_bytes..).unwrap_or(&[]);
        let validity = if null_count > 0 {
            match decode_validity(&slice[..null_bytes.min(slice.len())], length, &mut budget) {
                Ok(v) => v,
                Err(r) => {
                    walker.skip(path, r);
                    return;
                }
            }
        } else {
            None
        };

        let col = match vtype {
            0 => {
                if data.len() < length.div_ceil(8) {
                    walker.skip(path, "corrupt");
                    return;
                }
                let mut values = Vec::with_capacity(length.min(4096));
                for i in 0..length {
                    let b = data[i / 8];
                    values.push((b >> (i % 8)) & 1 != 0);
                }
                FeatherCol::Bools { validity, values }
            }
            1..=8 | 13 => {
                // `pyarrow` writes pandas Categorical columns as INT* with CategoryMetadata.
                let levels = match read_feather_v1_category_levels(col_tbl, bytes, &mut budget) {
                    Ok(lv) => lv,
                    Err(r) => {
                        walker.skip(path, r);
                        return;
                    }
                };
                let (bw, signed) = match vtype {
                    1 => (8, true),
                    2 => (16, true),
                    3 | 13 => (32, true),
                    4 => (64, true),
                    5 => (8, false),
                    6 => (16, false),
                    7 => (32, false),
                    _ => (64, false),
                };
                if let Some(levels) = levels {
                    let mut indices = Vec::with_capacity(length.min(4096));
                    for i in 0..length {
                        if validity.as_ref().is_some_and(|v| !v[i]) {
                            indices.push(None);
                        } else {
                            let v = match read_int_at(data, i, bw, signed) {
                                Ok(v) => v,
                                Err(r) => {
                                    walker.skip(path, r);
                                    return;
                                }
                            };
                            indices.push(usize::try_from(v).ok());
                        }
                    }
                    FeatherCol::Category { levels, indices }
                } else {
                    let mut col_vals = Vec::with_capacity(length.min(4096));
                    for i in 0..length {
                        if validity.as_ref().is_some_and(|v| !v[i]) {
                            col_vals.push(Zeroizing::new(String::new()));
                        } else {
                            let v = match read_int_at(data, i, bw, signed) {
                                Ok(v) => v,
                                Err(r) => {
                                    walker.skip(path, r);
                                    return;
                                }
                            };
                            col_vals.push(Zeroizing::new(v.to_string()));
                        }
                    }
                    FeatherCol::Strings(col_vals)
                }
            }
            9 => {
                let mut col_vals = Vec::with_capacity(length.min(4096));
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(b) = data.get(i * 4..i * 4 + 4) {
                        col_vals.push(Zeroizing::new(format!(
                            "{}",
                            f32::from_le_bytes([b[0], b[1], b[2], b[3]])
                        )));
                    } else {
                        walker.skip(path, "corrupt");
                        return;
                    }
                }
                FeatherCol::Strings(col_vals)
            }
            10 => {
                let mut col_vals = Vec::with_capacity(length.min(4096));
                for i in 0..length {
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(b) = data.get(i * 8..i * 8 + 8) {
                        col_vals.push(Zeroizing::new(format!(
                            "{}",
                            f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                        )));
                    } else {
                        walker.skip(path, "corrupt");
                        return;
                    }
                }
                FeatherCol::Strings(col_vals)
            }
            11 | 12 | 17 | 18 => {
                let large = matches!(vtype, 17 | 18);
                let is_bin = matches!(vtype, 12 | 18);
                let off_w = if large { 8 } else { 4 };
                let off_bytes = (length + 1).saturating_mul(off_w).next_multiple_of(8);
                let Some(obuf) = data.get(..off_bytes) else {
                    walker.skip(path, "corrupt");
                    return;
                };
                let dbuf = data.get(off_bytes..).unwrap_or(&[]);
                let bits = if large { 64 } else { 32 };
                let mut prev = match read_int_at(obuf, 0, bits, true)
                    .and_then(|v| usize::try_from(v).map_err(|_| "corrupt"))
                {
                    Ok(v) => v,
                    Err(r) => {
                        walker.skip(path, r);
                        return;
                    }
                };
                let mut col_vals = Vec::with_capacity(length.min(4096));
                for i in 0..length {
                    let next = match read_int_at(obuf, i + 1, bits, true)
                        .and_then(|v| usize::try_from(v).map_err(|_| "corrupt"))
                    {
                        Ok(v) if v >= prev => v,
                        _ => {
                            walker.skip(path, "corrupt");
                            return;
                        }
                    };
                    if validity.as_ref().is_some_and(|v| !v[i]) {
                        col_vals.push(Zeroizing::new(String::new()));
                    } else if let Some(raw) = dbuf.get(prev..next) {
                        if is_bin {
                            let mut s = Zeroizing::new(String::new());
                            if let Err(r) = attachments.handle_blob(
                                &mut budget,
                                &address,
                                i as u32 + 1,
                                ci + 1,
                                raw,
                                &mut s,
                            ) {
                                walker.skip(path, r);
                                return;
                            }
                            col_vals.push(s);
                        } else {
                            if let Err(r) = budget.charge(raw.len()) {
                                walker.skip(path, r);
                                return;
                            }
                            col_vals
                                .push(Zeroizing::new(String::from_utf8_lossy(raw).into_owned()));
                        }
                    } else {
                        walker.skip(path, "corrupt");
                        return;
                    }
                    prev = next;
                }
                FeatherCol::Strings(col_vals)
            }
            _ => {
                unsupported_skipped = true;
                FeatherCol::Strings(vec![Zeroizing::new(String::new()); length])
            }
        };
        cols.push(col);
    }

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
        let mut budget = RowBudget::new(&mut walker.bytes_left);
        let mut row_res = Ok(());
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0
                && let Err(e) = budget.push_char(&mut chunk, '\t')
            {
                row_res = Err(e);
                break;
            }
            let cell_res = match col {
                FeatherCol::Strings(v) => match v.get(r) {
                    Some(s) => budget.push_sanitized(&mut chunk, s),
                    None => Ok(()),
                },
                FeatherCol::Bools { validity, values } => {
                    if validity
                        .as_ref()
                        .is_some_and(|v| !v.get(r).copied().unwrap_or(false))
                    {
                        Ok(())
                    } else if let Some(&b) = values.get(r) {
                        budget.push_str(&mut chunk, if b { "true" } else { "false" })
                    } else {
                        Ok(())
                    }
                }
                FeatherCol::Category { levels, indices } => {
                    if let Some(Some(idx)) = indices.get(r)
                        && let Some(s) = levels.get(*idx)
                    {
                        budget.push_sanitized(&mut chunk, s)
                    } else {
                        Ok(())
                    }
                }
            };
            if let Err(e) = cell_res {
                row_res = Err(e);
                break;
            }
        }
        if let Ok(()) = row_res
            && let Err(e) = budget.push_char(&mut chunk, '\n')
        {
            row_res = Err(e);
        }
        if let Err(reason) = row_res {
            chunk.truncate(row_start);
            if !chunk.is_empty() {
                let text = std::mem::take(&mut *chunk);
                walker.rows(address.clone(), text, Some(&header), first_line);
            }
            walker.skip(&address, reason);
            return;
        }
        let written = chunk.len() - row_start;
        if written < ROW_COST
            && let Err(reason) = walker.charge(ROW_COST - written)
        {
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
        walker.rows(address.clone(), text, Some(&header), first_line);
    }
    if unsupported_skipped {
        walker.note_skipped(&address, "unsupported");
    }
    attachments.flush(walker, path, &address, depth);
}
