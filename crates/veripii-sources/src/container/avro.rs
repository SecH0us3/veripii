//! Apache Avro Object Container File (`.avro`) extractor, pure-Rust and in-memory.
//!
//! Nothing is written to disk. Metadata, schema nesting, codec decompression,
//! decimal scales, element budgets and output row chunks are all bounded before
//! allocation, and decoded buffers are kept in `Zeroizing` memory.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::rc::Rc;

use serde_json::Value;
use zeroize::Zeroizing;

use super::datalake::{
    AttachmentCollector, MAX_DECIMAL_SCALE, VALUE_COST, format_date, format_i128_decimal,
    format_time_millis, format_timestamp_millis, push_sanitized, sanitize_cell,
};
use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, XZ_MEMORY_KB, join};

pub(super) const MAGIC: &[u8] = b"Obj\x01";

const ROW_COST: usize = 32;
const MAX_METADATA_ENTRIES: usize = 1024;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_VALUE_DEPTH: usize = 64;
const MAX_COLUMNS: usize = 10_000;
const MAX_FIXED_BYTES: usize = 16 * 1024 * 1024;
const SYNC_MARKER_LEN: usize = 16;

pub(crate) fn is_avro(head: &[u8]) -> bool {
    head.starts_with(MAGIC)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalType {
    Uuid,
    Date,
    TimeMillis,
    TimeMicros,
    TimestampMillis,
    TimestampMicros,
    Decimal { scale: usize },
}

#[derive(Debug)]
enum Schema {
    Null,
    Boolean,
    Int(Option<LogicalType>),
    Long(Option<LogicalType>),
    Float,
    Double,
    Bytes(Option<LogicalType>),
    String,
    Fixed {
        size: usize,
        logical: Option<LogicalType>,
    },
    Enum {
        symbols: Vec<String>,
    },
    Array(Rc<Schema>),
    Map(Rc<Schema>),
    Union(Vec<Rc<Schema>>),
    Record {
        fields: Vec<(String, Rc<Schema>)>,
    },
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn read_byte(&mut self) -> Result<u8, Reason> {
        let b = *self.bytes.get(self.at).ok_or("corrupt")?;
        self.at += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Reason> {
        let end = self.at.checked_add(len).ok_or("corrupt")?;
        let slice = self.bytes.get(self.at..end).ok_or("corrupt")?;
        self.at = end;
        Ok(slice)
    }

    fn read_zigzag_i64(&mut self) -> Result<i64, Reason> {
        let mut raw = 0u64;
        for shift in (0..70).step_by(7) {
            let b = self.read_byte()?;
            if shift == 63 && b > 1 {
                return Err("corrupt");
            }
            raw |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(((raw >> 1) as i64) ^ -((raw & 1) as i64));
            }
        }
        Err("corrupt")
    }

    fn read_non_neg_len(&mut self) -> Result<usize, Reason> {
        let n = self.read_zigzag_i64()?;
        usize::try_from(n).map_err(|_| "corrupt")
    }

    fn read_avro_bytes(&mut self) -> Result<&'a [u8], Reason> {
        let len = self.read_non_neg_len()?;
        self.read_bytes(len)
    }

    fn read_avro_string(&mut self) -> Result<&'a str, Reason> {
        let raw = self.read_avro_bytes()?;
        std::str::from_utf8(raw).map_err(|_| "corrupt")
    }
}

struct SchemaCompiler {
    /// Stored behind `Rc` so named type references share the compiled node
    /// instead of deep-cloning it (avoiding exponential `2^n` growth).
    named: HashMap<String, Rc<Schema>>,
    visiting: HashSet<String>,
    total_fields: usize,
}

impl SchemaCompiler {
    fn new() -> Self {
        Self {
            named: HashMap::new(),
            visiting: HashSet::new(),
            total_fields: 0,
        }
    }

    fn qualify(name: &str, explicit_ns: Option<&str>, enclosing_ns: Option<&str>) -> String {
        if name.contains('.') {
            return name.to_string();
        }
        let ns = explicit_ns.or(enclosing_ns);
        match ns {
            Some(ns) if !ns.is_empty() => format!("{ns}.{name}"),
            _ => name.to_string(),
        }
    }

    fn parse_logical(obj: &serde_json::Map<String, Value>) -> Result<Option<LogicalType>, Reason> {
        let Some(kind) = obj.get("logicalType").and_then(Value::as_str) else {
            return Ok(None);
        };
        Ok(match kind {
            "uuid" => Some(LogicalType::Uuid),
            "date" => Some(LogicalType::Date),
            "time-millis" => Some(LogicalType::TimeMillis),
            "time-micros" => Some(LogicalType::TimeMicros),
            "timestamp-millis" | "local-timestamp-millis" => Some(LogicalType::TimestampMillis),
            "timestamp-micros" | "local-timestamp-micros" => Some(LogicalType::TimestampMicros),
            "decimal" => {
                let raw_scale = obj.get("scale").and_then(Value::as_u64).unwrap_or(0);
                let scale = usize::try_from(raw_scale).map_err(|_| "unsupported")?;
                if scale > MAX_DECIMAL_SCALE {
                    return Err("unsupported");
                }
                Some(LogicalType::Decimal { scale })
            }
            _ => None,
        })
    }

    fn compile(
        &mut self,
        value: &Value,
        enclosing_ns: Option<&str>,
        depth: usize,
    ) -> Result<Rc<Schema>, Reason> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err("unsupported");
        }
        match value {
            Value::String(name) => self.compile_name(name, enclosing_ns),
            Value::Array(items) => {
                let mut variants = Vec::with_capacity(items.len().min(64));
                for item in items {
                    variants.push(self.compile(item, enclosing_ns, depth + 1)?);
                }
                Ok(Rc::new(Schema::Union(variants)))
            }
            Value::Object(obj) => {
                let kind = obj.get("type").ok_or("corrupt")?;
                let logical = Self::parse_logical(obj)?;
                match kind {
                    Value::String(t) => match t.as_str() {
                        "null" => Ok(Rc::new(Schema::Null)),
                        "boolean" => Ok(Rc::new(Schema::Boolean)),
                        "int" => Ok(Rc::new(Schema::Int(logical))),
                        "long" => Ok(Rc::new(Schema::Long(logical))),
                        "float" => Ok(Rc::new(Schema::Float)),
                        "double" => Ok(Rc::new(Schema::Double)),
                        "bytes" => Ok(Rc::new(Schema::Bytes(logical))),
                        "string" => Ok(Rc::new(Schema::String)),
                        "record" => {
                            let raw_name =
                                obj.get("name").and_then(Value::as_str).ok_or("corrupt")?;
                            let explicit_ns = obj.get("namespace").and_then(Value::as_str);
                            let full_name = Self::qualify(raw_name, explicit_ns, enclosing_ns);
                            let next_ns =
                                full_name.rsplit_once('.').map(|(ns, _)| ns).unwrap_or("");
                            if !self.visiting.insert(full_name.clone()) {
                                return Err("unsupported");
                            }
                            let fields_val = obj
                                .get("fields")
                                .and_then(Value::as_array)
                                .ok_or("corrupt")?;
                            let mut fields = Vec::with_capacity(fields_val.len().min(MAX_COLUMNS));
                            for f in fields_val {
                                self.total_fields = self
                                    .total_fields
                                    .checked_add(1)
                                    .filter(|&c| c <= MAX_COLUMNS)
                                    .ok_or("unsupported")?;
                                let fobj = f.as_object().ok_or("corrupt")?;
                                let fname =
                                    fobj.get("name").and_then(Value::as_str).ok_or("corrupt")?;
                                let ftype = fobj.get("type").ok_or("corrupt")?;
                                let schema = self.compile(ftype, Some(next_ns), depth + 1)?;
                                fields.push((fname.to_string(), schema));
                            }
                            self.visiting.remove(&full_name);
                            let schema = Rc::new(Schema::Record { fields });
                            self.named.insert(full_name, Rc::clone(&schema));
                            Ok(schema)
                        }
                        "enum" => {
                            let raw_name =
                                obj.get("name").and_then(Value::as_str).ok_or("corrupt")?;
                            let explicit_ns = obj.get("namespace").and_then(Value::as_str);
                            let full_name = Self::qualify(raw_name, explicit_ns, enclosing_ns);
                            let syms = obj
                                .get("symbols")
                                .and_then(Value::as_array)
                                .ok_or("corrupt")?;
                            let mut symbols = Vec::with_capacity(syms.len().min(MAX_COLUMNS));
                            for s in syms {
                                symbols.push(s.as_str().ok_or("corrupt")?.to_string());
                            }
                            let schema = Rc::new(Schema::Enum { symbols });
                            self.named.insert(full_name, Rc::clone(&schema));
                            Ok(schema)
                        }
                        "fixed" => {
                            let raw_name =
                                obj.get("name").and_then(Value::as_str).ok_or("corrupt")?;
                            let explicit_ns = obj.get("namespace").and_then(Value::as_str);
                            let full_name = Self::qualify(raw_name, explicit_ns, enclosing_ns);
                            let size = obj
                                .get("size")
                                .and_then(Value::as_u64)
                                .and_then(|s| usize::try_from(s).ok())
                                .filter(|&s| s <= MAX_FIXED_BYTES)
                                .ok_or("corrupt")?;
                            let schema = Rc::new(Schema::Fixed { size, logical });
                            self.named.insert(full_name, Rc::clone(&schema));
                            Ok(schema)
                        }
                        "array" => {
                            let items = obj.get("items").ok_or("corrupt")?;
                            let inner = self.compile(items, enclosing_ns, depth + 1)?;
                            Ok(Rc::new(Schema::Array(inner)))
                        }
                        "map" => {
                            let values = obj.get("values").ok_or("corrupt")?;
                            let inner = self.compile(values, enclosing_ns, depth + 1)?;
                            Ok(Rc::new(Schema::Map(inner)))
                        }
                        other => self.compile_name(other, enclosing_ns),
                    },
                    other => self.compile(other, enclosing_ns, depth + 1),
                }
            }
            _ => Err("corrupt"),
        }
    }

    fn compile_name(&self, name: &str, enclosing_ns: Option<&str>) -> Result<Rc<Schema>, Reason> {
        match name {
            "null" => Ok(Rc::new(Schema::Null)),
            "boolean" => Ok(Rc::new(Schema::Boolean)),
            "int" => Ok(Rc::new(Schema::Int(None))),
            "long" => Ok(Rc::new(Schema::Long(None))),
            "float" => Ok(Rc::new(Schema::Float)),
            "double" => Ok(Rc::new(Schema::Double)),
            "bytes" => Ok(Rc::new(Schema::Bytes(None))),
            "string" => Ok(Rc::new(Schema::String)),
            _ => {
                let full = Self::qualify(name, None, enclosing_ns);
                if self.visiting.contains(&full) {
                    return Err("unsupported");
                }
                self.named
                    .get(&full)
                    .or_else(|| self.named.get(name))
                    .map(Rc::clone)
                    .ok_or("corrupt")
            }
        }
    }
}

fn read_header(bytes: &[u8]) -> Result<(Rc<Schema>, String, [u8; SYNC_MARKER_LEN], usize), Reason> {
    let mut cur = Cursor::new(bytes);
    let magic = cur.read_bytes(MAGIC.len())?;
    if magic != MAGIC {
        return Err("corrupt");
    }
    let mut meta_entries = 0usize;
    let mut meta_bytes = 0usize;
    let mut schema_json: Option<Zeroizing<Vec<u8>>> = None;
    let mut codec: Option<String> = None;

    loop {
        let count = cur.read_zigzag_i64()?;
        if count == 0 {
            break;
        }
        let abs_count = if count < 0 {
            let abs = count.checked_neg().ok_or("corrupt")?;
            let _block_size = cur.read_non_neg_len()?;
            usize::try_from(abs).map_err(|_| "corrupt")?
        } else {
            usize::try_from(count).map_err(|_| "corrupt")?
        };
        if abs_count > MAX_METADATA_ENTRIES {
            return Err("limit_entries");
        }
        for _ in 0..abs_count {
            meta_entries = meta_entries
                .checked_add(1)
                .filter(|&c| c <= MAX_METADATA_ENTRIES)
                .ok_or("limit_entries")?;
            let key = cur.read_avro_bytes()?;
            let val = cur.read_avro_bytes()?;
            meta_bytes = meta_bytes
                .checked_add(key.len())
                .and_then(|n| n.checked_add(val.len()))
                .filter(|&n| n <= MAX_METADATA_BYTES)
                .ok_or("limit_size")?;
            match key {
                b"avro.schema" => schema_json = Some(Zeroizing::new(val.to_vec())),
                b"avro.codec" => {
                    codec = Some(std::str::from_utf8(val).map_err(|_| "corrupt")?.to_string());
                }
                _ => {}
            }
        }
    }

    let sync_slice = cur.read_bytes(SYNC_MARKER_LEN)?;
    let mut sync = [0u8; SYNC_MARKER_LEN];
    sync.copy_from_slice(sync_slice);

    let schema_bytes = schema_json.ok_or("corrupt")?;
    let json_val: Value = serde_json::from_slice(&schema_bytes).map_err(|_| "corrupt")?;
    let mut compiler = SchemaCompiler::new();
    let schema = compiler.compile(&json_val, None, 0)?;

    let codec = codec.unwrap_or_else(|| "null".to_string());
    Ok((schema, codec, sync, cur.at))
}

fn decompress_block(
    walker: &mut Walker,
    codec: &str,
    compressed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Reason> {
    let packed = compressed.len() as u64;
    match codec {
        "null" => {
            walker.charge(compressed.len())?;
            Ok(Zeroizing::new(compressed.to_vec()))
        }
        "deflate" => walker.read(flate2::read::DeflateDecoder::new(compressed), packed),
        "snappy" => {
            if compressed.len() < 4 {
                return Err("corrupt");
            }
            let (payload, crc_tail) = compressed.split_at(compressed.len() - 4);
            let expected_crc =
                u32::from_be_bytes([crc_tail[0], crc_tail[1], crc_tail[2], crc_tail[3]]);
            let expected_len = snap::raw::decompress_len(payload).map_err(|_| "corrupt")? as u64;
            let by_ratio = packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES);
            let allowed = by_ratio.min(walker.bytes_left);
            if expected_len > allowed {
                return Err(if allowed == walker.bytes_left {
                    "limit_size"
                } else {
                    "limit_ratio"
                });
            }
            let mut out = Zeroizing::new(vec![0u8; expected_len as usize]);
            let written = snap::raw::Decoder::new()
                .decompress(payload, &mut out)
                .map_err(|_| "corrupt")?;
            out.truncate(written);
            let mut crc = flate2::Crc::new();
            crc.update(&out);
            if crc.sum() != expected_crc {
                return Err("corrupt");
            }
            walker.bytes_left -= out.len() as u64;
            Ok(out)
        }
        "zstandard" => walker.read(crate::image::ZstdFrames::new(compressed), packed),
        "bzip2" => walker.read(bzip2::read::MultiBzDecoder::new(compressed), packed),
        "xz" => walker.read(
            lzma_rust2::XzReader::new_mem_limit(compressed, true, XZ_MEMORY_KB),
            packed,
        ),
        _ => Err("unsupported"),
    }
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    let (schema, codec, sync_marker, mut at) = match read_header(bytes) {
        Ok(h) => h,
        Err(reason) => {
            walker.skip(path, reason);
            return;
        }
    };
    if !matches!(
        codec.as_str(),
        "null" | "deflate" | "snappy" | "zstandard" | "bzip2" | "xz"
    ) {
        walker.skip(path, "unsupported");
        return;
    }

    let address = join(path, "rows");
    let header = match schema.as_ref() {
        Schema::Record { fields } => fields
            .iter()
            .map(|(n, _)| sanitize_cell(n))
            .collect::<Vec<_>>()
            .join("\t"),
        _ => "value".to_string(),
    };

    let mut chunk = Zeroizing::new(String::new());
    let mut first_line = 1u32;
    let mut line = 0u32;
    let mut attachments = AttachmentCollector::new(walker);

    let flush = |walker: &mut Walker,
                 chunk: &mut Zeroizing<String>,
                 first_line: &mut u32,
                 cur_line: u32| {
        if !chunk.is_empty() {
            let text = std::mem::take(&mut **chunk);
            walker.rows(address.clone(), text, Some(&header), *first_line);
            *first_line = cur_line.saturating_add(1);
        }
    };

    // Ratio budget across the whole Avro file to catch huge counts of zero-byte elements.
    let mut ratio_left = (bytes.len() as u64)
        .saturating_mul(MAX_RATIO)
        .max(RATIO_FLOOR_BYTES);

    while at < bytes.len() {
        let mut block_cur = Cursor::new(&bytes[at..]);
        let object_count = match block_cur.read_non_neg_len() {
            Ok(n) => n,
            Err(r) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
        };
        let byte_count = match block_cur.read_non_neg_len() {
            Ok(n) => n,
            Err(r) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
        };
        let compressed = match block_cur.read_bytes(byte_count) {
            Ok(c) => c,
            Err(r) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
        };
        let block_sync = match block_cur.read_bytes(SYNC_MARKER_LEN) {
            Ok(s) => s,
            Err(r) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
        };
        if block_sync != sync_marker {
            flush(walker, &mut chunk, &mut first_line, line);
            walker.skip(&address, "corrupt");
            return;
        }
        at = at.saturating_add(block_cur.at);

        let decompressed = match decompress_block(walker, &codec, compressed) {
            Ok(buf) => buf,
            Err(reason) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, reason);
                return;
            }
        };

        let mut val_cur = Cursor::new(&decompressed);
        for _ in 0..object_count {
            let row_start = chunk.len();
            line = line.saturating_add(1);
            let mut ctx = DecodeCtx {
                address: &address,
                line,
                col: 0,
                bytes_left: &mut walker.bytes_left,
                ratio_left: &mut ratio_left,
                attachments: &mut attachments,
            };
            let decoded = match schema.as_ref() {
                Schema::Record { fields } => {
                    let mut ok = Ok(());
                    for (idx, (_, fschema)) in fields.iter().enumerate() {
                        if idx > 0 {
                            chunk.push('\t');
                        }
                        ctx.col = idx + 1;
                        if let Err(r) = decode_value(&mut val_cur, fschema, &mut chunk, &mut ctx, 0)
                        {
                            ok = Err(r);
                            break;
                        }
                    }
                    ok
                }
                other => {
                    ctx.col = 1;
                    decode_value(&mut val_cur, other, &mut chunk, &mut ctx, 0)
                }
            };
            chunk.push('\n');
            if let Err(r) = decoded {
                chunk.truncate(row_start);
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            let cost = (chunk.len() - row_start).max(ROW_COST);
            if let Err(r) = walker.charge(cost) {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            if chunk.len() >= CHUNK_BYTES {
                flush(walker, &mut chunk, &mut first_line, line);
            }
        }
        if val_cur.remaining() > 0 {
            flush(walker, &mut chunk, &mut first_line, line);
            walker.skip(&address, "corrupt");
            return;
        }
    }

    flush(walker, &mut chunk, &mut first_line, line);
    attachments.flush(walker, path, &address, depth);
}

struct DecodeCtx<'a> {
    address: &'a Path,
    line: u32,
    col: usize,
    bytes_left: &'a mut u64,
    ratio_left: &'a mut u64,
    attachments: &'a mut AttachmentCollector,
}

impl DecodeCtx<'_> {
    fn charge(&mut self, amount: usize) -> Result<(), Reason> {
        let amt = amount as u64;
        if amt > *self.bytes_left {
            return Err("limit_size");
        }
        if amt > *self.ratio_left {
            return Err("limit_ratio");
        }
        *self.bytes_left -= amt;
        *self.ratio_left -= amt;
        Ok(())
    }

    fn handle_bytes(
        &mut self,
        raw: &[u8],
        logical: Option<LogicalType>,
        out: &mut String,
    ) -> Result<(), Reason> {
        if let Some(LogicalType::Decimal { scale }) = logical {
            return format_decimal(raw, scale, out);
        }
        self.attachments
            .handle_blob(self.address, self.line, self.col, raw, out);
        Ok(())
    }
}

fn decode_value(
    cur: &mut Cursor<'_>,
    schema: &Schema,
    out: &mut String,
    ctx: &mut DecodeCtx<'_>,
    depth: usize,
) -> Result<(), Reason> {
    if depth > MAX_VALUE_DEPTH {
        return Err("unsupported");
    }
    match schema {
        Schema::Null => Ok(()),
        Schema::Boolean => {
            let b = cur.read_byte()?;
            match b {
                0 => out.push_str("false"),
                1 => out.push_str("true"),
                _ => return Err("corrupt"),
            }
            Ok(())
        }
        Schema::Int(logical) => {
            let v = cur.read_zigzag_i64()?;
            let v = i32::try_from(v).map_err(|_| "corrupt")?;
            match logical {
                Some(LogicalType::Date) => format_date(i64::from(v), out),
                Some(LogicalType::TimeMillis) => format_time_millis(i64::from(v), out),
                _ => {
                    let _ = write!(out, "{v}");
                }
            }
            Ok(())
        }
        Schema::Long(logical) => {
            let v = cur.read_zigzag_i64()?;
            match logical {
                Some(LogicalType::TimeMicros) => format_time_micros(v, out),
                Some(LogicalType::TimestampMillis) => format_timestamp_millis(v, out),
                Some(LogicalType::TimestampMicros) => format_timestamp_micros(v, out),
                _ => {
                    let _ = write!(out, "{v}");
                }
            }
            Ok(())
        }
        Schema::Float => {
            let b = cur.read_bytes(4)?;
            let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let _ = write!(out, "{v}");
            Ok(())
        }
        Schema::Double => {
            let b = cur.read_bytes(8)?;
            let v = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let _ = write!(out, "{v}");
            Ok(())
        }
        Schema::Bytes(logical) => {
            let raw = cur.read_avro_bytes()?;
            ctx.handle_bytes(raw, *logical, out)
        }
        Schema::Fixed { size, logical } => {
            let raw = cur.read_bytes(*size)?;
            ctx.handle_bytes(raw, *logical, out)
        }
        Schema::String => {
            let s = cur.read_avro_string()?;
            push_sanitized(out, s);
            Ok(())
        }
        Schema::Enum { symbols } => {
            let idx = cur.read_non_neg_len()?;
            let sym = symbols.get(idx).ok_or("corrupt")?;
            push_sanitized(out, sym);
            Ok(())
        }
        Schema::Array(item_schema) => {
            out.push('[');
            let mut first = true;
            loop {
                let count = cur.read_zigzag_i64()?;
                if count == 0 {
                    break;
                }
                let abs_count = if count < 0 {
                    let abs = count.checked_neg().ok_or("corrupt")?;
                    let _block_size = cur.read_non_neg_len()?;
                    usize::try_from(abs).map_err(|_| "corrupt")?
                } else {
                    usize::try_from(count).map_err(|_| "corrupt")?
                };
                // Pre-charge declared count to reject 2^40 arrays of null/empty records immediately.
                let pre_cost = abs_count.saturating_mul(VALUE_COST);
                ctx.charge(pre_cost)?;
                for _ in 0..abs_count {
                    if !first {
                        out.push_str(", ");
                    }
                    first = false;
                    decode_value(cur, item_schema, out, ctx, depth + 1)?;
                }
            }
            out.push(']');
            Ok(())
        }
        Schema::Map(val_schema) => {
            out.push('{');
            let mut first = true;
            loop {
                let count = cur.read_zigzag_i64()?;
                if count == 0 {
                    break;
                }
                let abs_count = if count < 0 {
                    let abs = count.checked_neg().ok_or("corrupt")?;
                    let _block_size = cur.read_non_neg_len()?;
                    usize::try_from(abs).map_err(|_| "corrupt")?
                } else {
                    usize::try_from(count).map_err(|_| "corrupt")?
                };
                let pre_cost = abs_count.saturating_mul(VALUE_COST);
                ctx.charge(pre_cost)?;
                for _ in 0..abs_count {
                    if !first {
                        out.push_str(", ");
                    }
                    first = false;
                    let key = cur.read_avro_string()?;
                    push_sanitized(out, key);
                    out.push_str(": ");
                    decode_value(cur, val_schema, out, ctx, depth + 1)?;
                }
            }
            out.push('}');
            Ok(())
        }
        Schema::Union(variants) => {
            let idx = cur.read_non_neg_len()?;
            let schema = variants.get(idx).ok_or("corrupt")?;
            decode_value(cur, schema, out, ctx, depth + 1)
        }
        Schema::Record { fields } => {
            ctx.charge(VALUE_COST)?;
            out.push('{');
            for (idx, (fname, fschema)) in fields.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                push_sanitized(out, fname);
                out.push_str(": ");
                decode_value(cur, fschema, out, ctx, depth + 1)?;
            }
            out.push('}');
            Ok(())
        }
    }
}

fn format_time_micros(us: i64, out: &mut String) {
    let total = us.max(0);
    let h = total / 3_600_000_000;
    let m = (total / 60_000_000) % 60;
    let s = (total / 1_000_000) % 60;
    let rem = total % 1_000_000;
    let _ = write!(out, "{h:02}:{m:02}:{s:02}.{rem:06}");
}

fn format_timestamp_micros(us: i64, out: &mut String) {
    let days = us.div_euclid(86_400_000_000);
    let rem = us.rem_euclid(86_400_000_000);
    format_date(days, out);
    out.push('T');
    format_time_micros(rem, out);
    out.push('Z');
}

fn format_decimal(raw: &[u8], scale: usize, out: &mut String) -> Result<(), Reason> {
    if raw.is_empty() {
        out.push('0');
        return Ok(());
    }
    if scale > MAX_DECIMAL_SCALE {
        return Err("unsupported");
    }
    if raw.len() > 16 {
        let _ = write!(out, "0x");
        for b in raw {
            let _ = write!(out, "{b:02x}");
        }
        return Ok(());
    }
    let sign_byte = if raw[0] & 0x80 != 0 { 0xFF } else { 0x00 };
    let mut buf = [sign_byte; 16];
    let start = 16 - raw.len();
    buf[start..].copy_from_slice(raw);
    let val = i128::from_be_bytes(buf);
    format_i128_decimal(val, scale, out)
}
