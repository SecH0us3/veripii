//! Apache ORC (`.orc`) extractor, pure-Rust and in-memory.
//!
//! Includes a minimal bounded protobuf wire reader, ORC chunked stream
//! decompression (`NONE`, `ZLIB`, `SNAPPY`, `LZ4`, `ZSTD`), and Byte/Integer
//! RLEv1/RLEv2 column decoders. All decompressed streams, numeric vectors, and
//! row buffers live in `Zeroizing` memory.

use std::io::Read as _;
use std::path::Path;

use zeroize::Zeroizing;

use super::datalake::{AttachmentCollector, MAX_DECIMAL_SCALE, RowBudget, VALUE_COST};
use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, join};

pub(super) const MAGIC: &[u8] = b"ORC";
const MAGIC_STR: &str = "ORC";

const ROW_COST: usize = 32;
const MAX_FOOTER_BYTES: usize = 64 * 1024 * 1024;
const MAX_COMPRESSION_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_COLUMNS: usize = 10_000;
const MAX_PROTO_DEPTH: usize = 32;
/// ORC timestamp epoch: 2015-01-01T00:00:00Z in Unix seconds.
const ORC_EPOCH_OFFSET_SECS: i64 = 1_420_070_400;

pub(crate) fn is_orc(_path: &Path, head: &[u8]) -> bool {
    head.starts_with(MAGIC)
        && head.len() >= 4
        && !head[3].is_ascii_alphabetic()
        && head.contains(&0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionKind {
    None,
    Zlib,
    Snappy,
    Lzo,
    Lz4,
    Zstd,
    Unknown(u64),
}

impl From<u64> for CompressionKind {
    fn from(v: u64) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Zlib,
            2 => Self::Snappy,
            3 => Self::Lzo,
            4 => Self::Lz4,
            5 => Self::Zstd,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeKind {
    Boolean,
    Byte,
    Short,
    Int,
    Long,
    Float,
    Double,
    String,
    Binary,
    Timestamp,
    List,
    Map,
    Struct,
    Union,
    Decimal,
    Date,
    Varchar,
    Char,
    TimestampInstant,
    Unknown(u64),
}

impl From<u64> for TypeKind {
    fn from(v: u64) -> Self {
        match v {
            0 => Self::Boolean,
            1 => Self::Byte,
            2 => Self::Short,
            3 => Self::Int,
            4 => Self::Long,
            5 => Self::Float,
            6 => Self::Double,
            7 => Self::String,
            8 => Self::Binary,
            9 => Self::Timestamp,
            10 => Self::List,
            11 => Self::Map,
            12 => Self::Struct,
            13 => Self::Union,
            14 => Self::Decimal,
            15 => Self::Date,
            16 => Self::Varchar,
            17 => Self::Char,
            18 => Self::TimestampInstant,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    Present,
    Data,
    Length,
    DictionaryData,
    DictionaryCount,
    Secondary,
    RowIndex,
    BloomFilter,
    BloomFilterUtf8,
    Other(u64),
}

impl From<u64> for StreamKind {
    fn from(v: u64) -> Self {
        match v {
            0 => Self::Present,
            1 => Self::Data,
            2 => Self::Length,
            3 => Self::DictionaryData,
            4 => Self::DictionaryCount,
            5 => Self::Secondary,
            6 => Self::RowIndex,
            7 => Self::BloomFilter,
            8 => Self::BloomFilterUtf8,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnEncodingKind {
    Direct,
    Dictionary,
    DirectV2,
    DictionaryV2,
    Unknown(u64),
}

impl From<u64> for ColumnEncodingKind {
    fn from(v: u64) -> Self {
        match v {
            0 => Self::Direct,
            1 => Self::Dictionary,
            2 => Self::DirectV2,
            3 => Self::DictionaryV2,
            other => Self::Unknown(other),
        }
    }
}

struct PostScript {
    footer_len: usize,
    compression: CompressionKind,
    block_size: usize,
}

#[derive(Default)]
struct StripeInfo {
    offset: u64,
    index_len: u64,
    data_len: u64,
    footer_len: u64,
    num_rows: u64,
}

struct OrcType {
    kind: TypeKind,
    subtypes: Vec<usize>,
    field_names: Vec<String>,
    scale: u32,
}

struct Footer {
    stripes: Vec<StripeInfo>,
    types: Vec<OrcType>,
}

struct StreamInfo {
    kind: StreamKind,
    column: usize,
    length: usize,
}

#[derive(Clone, Copy)]
struct ColumnEncoding {
    kind: ColumnEncodingKind,
    dictionary_size: usize,
}

struct StripeFooter {
    streams: Vec<StreamInfo>,
    columns: Vec<ColumnEncoding>,
}

struct Budget<'a> {
    row: RowBudget<'a>,
}

impl Budget<'_> {
    fn charge(&mut self, amount: usize) -> Result<(), Reason> {
        self.row.charge(amount)
    }

    fn charge_elements(&mut self, count: usize, elem_size: usize) -> Result<(), Reason> {
        self.row.charge_elements(count, elem_size)
    }
}

// --- Minimal bounded protobuf wire reader ---

struct Proto<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Proto<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn varint(&mut self) -> Result<u64, Reason> {
        let mut out = 0u64;
        for shift in (0..70).step_by(7) {
            let b = *self.bytes.get(self.at).ok_or("corrupt")?;
            self.at += 1;
            if shift == 63 && b > 1 {
                return Err("corrupt");
            }
            out |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
        }
        Err("corrupt")
    }

    fn len_delimited(&mut self) -> Result<&'a [u8], Reason> {
        let len = usize::try_from(self.varint()?).map_err(|_| "corrupt")?;
        let end = self.at.checked_add(len).ok_or("corrupt")?;
        let slice = self.bytes.get(self.at..end).ok_or("corrupt")?;
        self.at = end;
        Ok(slice)
    }

    fn skip(&mut self, wire: u64, depth: usize) -> Result<(), Reason> {
        if depth > MAX_PROTO_DEPTH {
            return Err("corrupt");
        }
        match wire {
            0 => self.varint().map(drop),
            1 => {
                let end = self.at.checked_add(8).ok_or("corrupt")?;
                if end > self.bytes.len() {
                    return Err("corrupt");
                }
                self.at = end;
                Ok(())
            }
            2 => self.len_delimited().map(drop),
            5 => {
                let end = self.at.checked_add(4).ok_or("corrupt")?;
                if end > self.bytes.len() {
                    return Err("corrupt");
                }
                self.at = end;
                Ok(())
            }
            _ => Err("corrupt"),
        }
    }

    fn for_each(
        &mut self,
        depth: usize,
        mut f: impl FnMut(&mut Self, u64, u64) -> Result<bool, Reason>,
    ) -> Result<(), Reason> {
        if depth > MAX_PROTO_DEPTH {
            return Err("corrupt");
        }
        while self.at < self.bytes.len() {
            let tag = self.varint()?;
            let field = tag >> 3;
            let wire = tag & 0x07;
            if field == 0 {
                return Err("corrupt");
            }
            if !f(self, field, wire)? {
                self.skip(wire, depth + 1)?;
            }
        }
        Ok(())
    }
}

fn parse_postscript(bytes: &[u8]) -> Result<PostScript, Reason> {
    let mut footer_len = 0usize;
    let mut compression = CompressionKind::None;
    let mut block_size = 256 * 1024usize;
    let mut magic = String::new();
    let mut p = Proto::new(bytes);
    p.for_each(0, |p, field, wire| match (field, wire) {
        (1, 0) => {
            footer_len = usize::try_from(p.varint()?).map_err(|_| "corrupt")?;
            Ok(true)
        }
        (2, 0) => {
            compression = CompressionKind::from(p.varint()?);
            Ok(true)
        }
        (3, 0) => {
            let bs = usize::try_from(p.varint()?).map_err(|_| "corrupt")?;
            block_size = bs.clamp(1, MAX_COMPRESSION_BLOCK_BYTES);
            Ok(true)
        }
        (8000, 2) => {
            magic = std::str::from_utf8(p.len_delimited()?)
                .map_err(|_| "corrupt")?
                .to_string();
            Ok(true)
        }
        _ => Ok(false),
    })?;
    if magic != MAGIC_STR {
        return Err("corrupt");
    }
    if footer_len > MAX_FOOTER_BYTES {
        return Err("limit_size");
    }
    Ok(PostScript {
        footer_len,
        compression,
        block_size,
    })
}

fn parse_footer(bytes: &[u8]) -> Result<Footer, Reason> {
    let mut stripes = Vec::new();
    let mut types = Vec::new();
    let mut encrypted = false;
    let mut p = Proto::new(bytes);
    p.for_each(0, |p, field, wire| match (field, wire) {
        (3, 2) => {
            let sub = p.len_delimited()?;
            let mut s = StripeInfo::default();
            Proto::new(sub).for_each(1, |sp, sf, sw| match (sf, sw) {
                (1, 0) => {
                    s.offset = sp.varint()?;
                    Ok(true)
                }
                (2, 0) => {
                    s.index_len = sp.varint()?;
                    Ok(true)
                }
                (3, 0) => {
                    s.data_len = sp.varint()?;
                    Ok(true)
                }
                (4, 0) => {
                    s.footer_len = sp.varint()?;
                    Ok(true)
                }
                (5, 0) => {
                    s.num_rows = sp.varint()?;
                    Ok(true)
                }
                _ => Ok(false),
            })?;
            stripes.push(s);
            Ok(true)
        }
        (4, 2) => {
            if types.len() >= MAX_COLUMNS {
                return Err("unsupported");
            }
            let sub = p.len_delimited()?;
            let mut kind = TypeKind::Unknown(u64::MAX);
            let mut subtypes = Vec::new();
            let mut field_names = Vec::new();
            let mut scale = 0u32;
            Proto::new(sub).for_each(1, |tp, tf, tw| match (tf, tw) {
                (1, 0) => {
                    kind = TypeKind::from(tp.varint()?);
                    Ok(true)
                }
                (2, 0) => {
                    subtypes.push(usize::try_from(tp.varint()?).map_err(|_| "corrupt")?);
                    Ok(true)
                }
                (2, 2) => {
                    let packed = tp.len_delimited()?;
                    let mut pp = Proto::new(packed);
                    while pp.at < pp.bytes.len() {
                        subtypes.push(usize::try_from(pp.varint()?).map_err(|_| "corrupt")?);
                    }
                    Ok(true)
                }
                (3, 2) => {
                    let name = std::str::from_utf8(tp.len_delimited()?).map_err(|_| "corrupt")?;
                    field_names.push(name.to_string());
                    Ok(true)
                }
                // Protobuf Type field 5 is `maximumLength`/`precision`; field 6 is `scale`.
                (6, 0) => {
                    let raw = tp.varint()?;
                    if raw > MAX_DECIMAL_SCALE as u64 {
                        return Err("unsupported");
                    }
                    scale = raw as u32;
                    Ok(true)
                }
                _ => Ok(false),
            })?;
            types.push(OrcType {
                kind,
                subtypes,
                field_names,
                scale,
            });
            Ok(true)
        }
        (10, 2) => {
            let sub = p.len_delimited()?;
            if !sub.is_empty() {
                encrypted = true;
            }
            Ok(true)
        }
        _ => Ok(false),
    })?;
    if encrypted {
        return Err("encrypted");
    }
    if types.is_empty() {
        return Err("corrupt");
    }
    validate_types(&types)?;
    Ok(Footer { stripes, types })
}

/// Validates that `types` rooted at `0` forms a strict tree (no cycles AND no
/// shared DAG nodes), preventing `2^n` exponential traversal blowups.
fn validate_types(types: &[OrcType]) -> Result<(), Reason> {
    let mut visited = vec![false; types.len()];
    fn dfs(
        types: &[OrcType],
        idx: usize,
        depth: usize,
        visited: &mut [bool],
    ) -> Result<(), Reason> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err("unsupported");
        }
        let Some(node) = types.get(idx) else {
            return Err("corrupt");
        };
        if visited[idx] {
            return Err("unsupported");
        }
        visited[idx] = true;
        for &child in &node.subtypes {
            dfs(types, child, depth + 1, visited)?;
        }
        Ok(())
    }
    dfs(types, 0, 0, &mut visited)
}

fn parse_stripe_footer(bytes: &[u8]) -> Result<StripeFooter, Reason> {
    let mut streams = Vec::new();
    let mut columns = Vec::new();
    let mut p = Proto::new(bytes);
    p.for_each(0, |p, field, wire| match (field, wire) {
        (1, 2) => {
            let sub = p.len_delimited()?;
            let mut kind = StreamKind::Other(u64::MAX);
            let mut column = 0usize;
            let mut length = 0usize;
            Proto::new(sub).for_each(1, |sp, sf, sw| match (sf, sw) {
                (1, 0) => {
                    kind = StreamKind::from(sp.varint()?);
                    Ok(true)
                }
                (2, 0) => {
                    column = usize::try_from(sp.varint()?).map_err(|_| "corrupt")?;
                    Ok(true)
                }
                (3, 0) => {
                    length = usize::try_from(sp.varint()?).map_err(|_| "corrupt")?;
                    Ok(true)
                }
                _ => Ok(false),
            })?;
            streams.push(StreamInfo {
                kind,
                column,
                length,
            });
            Ok(true)
        }
        (2, 2) => {
            let sub = p.len_delimited()?;
            let mut kind = ColumnEncodingKind::Unknown(u64::MAX);
            let mut dictionary_size = 0usize;
            Proto::new(sub).for_each(1, |cp, cf, cw| match (cf, cw) {
                (1, 0) => {
                    kind = ColumnEncodingKind::from(cp.varint()?);
                    Ok(true)
                }
                (2, 0) => {
                    dictionary_size = usize::try_from(cp.varint()?).map_err(|_| "corrupt")?;
                    Ok(true)
                }
                _ => Ok(false),
            })?;
            columns.push(ColumnEncoding {
                kind,
                dictionary_size,
            });
            Ok(true)
        }
        _ => Ok(false),
    })?;
    Ok(StripeFooter { streams, columns })
}

// --- ORC chunked stream decompression ---

fn decompress_stream(
    walker: &mut Walker,
    compression: CompressionKind,
    block_size: usize,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Reason> {
    if compression == CompressionKind::None {
        walker.charge(raw.len())?;
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    if matches!(
        compression,
        CompressionKind::Lzo | CompressionKind::Unknown(_)
    ) {
        return Err("unsupported");
    }
    let packed = raw.len() as u64;
    let by_ratio = packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES);
    let max_total = by_ratio.min(walker.bytes_left);
    let mut out = Zeroizing::new(Vec::new());
    let mut at = 0usize;

    while at < raw.len() {
        let hdr_end = at.checked_add(3).ok_or("corrupt")?;
        let h = raw.get(at..hdr_end).ok_or("corrupt")?;
        let header = u32::from_le_bytes([h[0], h[1], h[2], 0]);
        let is_original = (header & 1) != 0;
        let chunk_len = (header >> 1) as usize;
        if chunk_len > MAX_COMPRESSION_BLOCK_BYTES {
            return Err("limit_size");
        }
        let chunk_end = hdr_end.checked_add(chunk_len).ok_or("corrupt")?;
        let chunk = raw.get(hdr_end..chunk_end).ok_or("corrupt")?;
        at = chunk_end;

        let remaining = max_total.saturating_sub(out.len() as u64);
        if is_original {
            if chunk.len() as u64 > remaining {
                return Err(if max_total == walker.bytes_left {
                    "limit_size"
                } else {
                    "limit_ratio"
                });
            }
            out.extend_from_slice(chunk);
            continue;
        }
        match compression {
            CompressionKind::Zlib => {
                let mut dec = flate2::read::DeflateDecoder::new(chunk).take(remaining + 1);
                let before = out.len();
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
                if (out.len() - before) as u64 > remaining {
                    return Err(if max_total == walker.bytes_left {
                        "limit_size"
                    } else {
                        "limit_ratio"
                    });
                }
            }
            CompressionKind::Snappy => {
                let expected = snap::raw::decompress_len(chunk).map_err(|_| "corrupt")? as u64;
                if expected > remaining {
                    return Err(if max_total == walker.bytes_left {
                        "limit_size"
                    } else {
                        "limit_ratio"
                    });
                }
                let mut tmp = Zeroizing::new(vec![0u8; expected as usize]);
                let n = snap::raw::Decoder::new()
                    .decompress(chunk, &mut tmp)
                    .map_err(|_| "corrupt")?;
                out.extend_from_slice(&tmp[..n]);
            }
            CompressionKind::Lz4 => {
                let cap = block_size
                    .min(MAX_COMPRESSION_BLOCK_BYTES)
                    .min(remaining as usize);
                if cap == 0 && !chunk.is_empty() {
                    return Err(if max_total == walker.bytes_left {
                        "limit_size"
                    } else {
                        "limit_ratio"
                    });
                }
                let mut tmp = Zeroizing::new(vec![0u8; cap]);
                let n = lz4_flex::block::decompress_into(chunk, &mut tmp).map_err(|_| "corrupt")?;
                out.extend_from_slice(&tmp[..n]);
            }
            CompressionKind::Zstd => {
                let mut dec = crate::image::ZstdFrames::new(chunk).take(remaining + 1);
                let before = out.len();
                dec.read_to_end(&mut out).map_err(|_| "corrupt")?;
                if (out.len() - before) as u64 > remaining {
                    return Err(if max_total == walker.bytes_left {
                        "limit_size"
                    } else {
                        "limit_ratio"
                    });
                }
            }
            CompressionKind::None | CompressionKind::Lzo | CompressionKind::Unknown(_) => {
                return Err("unsupported");
            }
        }
    }
    walker.bytes_left = walker.bytes_left.saturating_sub(out.len() as u64);
    Ok(out)
}

// --- RLE decoders ---

fn read_uvarint(bytes: &[u8], at: &mut usize) -> Result<u64, Reason> {
    let mut val = 0u64;
    for shift in (0..70).step_by(7) {
        let b = *bytes.get(*at).ok_or("corrupt")?;
        *at += 1;
        if shift == 63 && b > 1 {
            return Err("corrupt");
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
    }
    Err("corrupt")
}

fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn decode_byte_rle(
    bytes: &[u8],
    count: usize,
    budget: &mut Budget<'_>,
) -> Result<Zeroizing<Vec<u8>>, Reason> {
    budget.charge_elements(count, 1)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count.min(4096)));
    let mut at = 0usize;
    while out.len() < count {
        let hdr = *bytes.get(at).ok_or("corrupt")?;
        at += 1;
        if hdr < 0x80 {
            let run = (hdr as usize) + 3;
            let val = *bytes.get(at).ok_or("corrupt")?;
            at += 1;
            let take = run.min(count - out.len());
            out.extend(std::iter::repeat_n(val, take));
        } else {
            let lit = 256usize - (hdr as usize);
            let end = at.checked_add(lit).ok_or("corrupt")?;
            let slice = bytes.get(at..end).ok_or("corrupt")?;
            let take = lit.min(count - out.len());
            out.extend_from_slice(&slice[..take]);
            at = end;
        }
    }
    Ok(out)
}

fn decode_bool_rle(
    bytes: &[u8],
    count: usize,
    budget: &mut Budget<'_>,
) -> Result<Vec<bool>, Reason> {
    let nbytes = count.div_ceil(8);
    budget.charge_elements(count, 1)?;
    let raw = decode_byte_rle(bytes, nbytes, budget)?;
    let mut out = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let byte = raw[i / 8];
        let bit = (byte >> (7 - (i % 8))) & 1 != 0;
        out.push(bit);
    }
    Ok(out)
}

fn fb_decode_width(enc: u8) -> u8 {
    match enc {
        0 => 1,
        1..=23 => enc + 1,
        24 => 26,
        25 => 28,
        26 => 30,
        27 => 32,
        28 => 40,
        29 => 48,
        30 => 56,
        31 => 64,
        _ => 1,
    }
}

/// ORC `closestFixedBits`: rounds a bit width up to the nearest valid fixed bit width.
fn closest_fixed_bits(n: u8) -> u8 {
    match n {
        0..=1 => 1,
        2..=24 => n,
        25..=26 => 26,
        27..=28 => 28,
        29..=30 => 30,
        31..=32 => 32,
        33..=40 => 40,
        41..=48 => 48,
        49..=56 => 56,
        _ => 64,
    }
}

fn read_bitpacked(
    bytes: &[u8],
    at: &mut usize,
    width: u8,
    count: usize,
) -> Result<Vec<u64>, Reason> {
    if width == 0 {
        return Ok(vec![0; count]);
    }
    let total_bits = count.checked_mul(width as usize).ok_or("corrupt")?;
    let total_bytes = total_bits.div_ceil(8);
    let end = at.checked_add(total_bytes).ok_or("corrupt")?;
    let data = bytes.get(*at..end).ok_or("corrupt")?;
    *at = end;

    let mut out = Vec::with_capacity(count.min(4096));
    let mut bit_pos = 0usize;
    for _ in 0..count {
        let mut val = 0u64;
        let mut rem = width as usize;
        while rem > 0 {
            let byte_idx = bit_pos / 8;
            let bit_off = bit_pos % 8;
            let avail = 8 - bit_off;
            let take = rem.min(avail);
            let mask = ((1u16 << take) - 1) as u8;
            let bits = (data[byte_idx] >> (avail - take)) & mask;
            val = (val << take) | u64::from(bits);
            bit_pos += take;
            rem -= take;
        }
        out.push(val);
    }
    Ok(out)
}

fn decode_int_rle_v1(
    bytes: &[u8],
    count: usize,
    signed: bool,
    budget: &mut Budget<'_>,
) -> Result<Zeroizing<Vec<i64>>, Reason> {
    budget.charge_elements(count, 8)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count.min(4096)));
    let mut at = 0usize;
    while out.len() < count {
        let hdr = *bytes.get(at).ok_or("corrupt")? as i8;
        at += 1;
        if hdr >= 0 {
            let run = (hdr as usize) + 3;
            let delta = *bytes.get(at).ok_or("corrupt")? as i8 as i64;
            at += 1;
            let base_raw = read_uvarint(bytes, &mut at)?;
            let base = if signed {
                zigzag_decode(base_raw)
            } else {
                base_raw as i64
            };
            let take = run.min(count - out.len());
            for i in 0..take {
                out.push(base.wrapping_add(delta.wrapping_mul(i as i64)));
            }
        } else {
            let lit = (-(hdr as i16)) as usize;
            let take = lit.min(count - out.len());
            for i in 0..lit {
                let raw = read_uvarint(bytes, &mut at)?;
                if i < take {
                    out.push(if signed {
                        zigzag_decode(raw)
                    } else {
                        raw as i64
                    });
                }
            }
        }
    }
    Ok(out)
}

fn decode_int_rle_v2(
    bytes: &[u8],
    count: usize,
    signed: bool,
    budget: &mut Budget<'_>,
) -> Result<Zeroizing<Vec<i64>>, Reason> {
    budget.charge_elements(count, 8)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count.min(4096)));
    let mut at = 0usize;
    while out.len() < count {
        let b0 = *bytes.get(at).ok_or("corrupt")?;
        at += 1;
        match b0 >> 6 {
            0 => {
                // Short Repeat
                let width = (((b0 >> 3) & 0x07) as usize) + 1;
                let run = ((b0 & 0x07) as usize) + 3;
                let end = at.checked_add(width).ok_or("corrupt")?;
                let slice = bytes.get(at..end).ok_or("corrupt")?;
                at = end;
                let mut raw = 0u64;
                for &b in slice {
                    raw = (raw << 8) | u64::from(b);
                }
                let val = if signed {
                    zigzag_decode(raw)
                } else {
                    raw as i64
                };
                let take = run.min(count - out.len());
                out.extend(std::iter::repeat_n(val, take));
            }
            1 => {
                // Direct
                let fb = (b0 >> 1) & 0x1f;
                let width = fb_decode_width(fb);
                let b1 = *bytes.get(at).ok_or("corrupt")?;
                at += 1;
                let run = ((((b0 & 1) as usize) << 8) | (b1 as usize)) + 1;
                let vals = read_bitpacked(bytes, &mut at, width, run)?;
                let take = run.min(count - out.len());
                for &raw in &vals[..take] {
                    out.push(if signed {
                        zigzag_decode(raw)
                    } else {
                        raw as i64
                    });
                }
            }
            2 => {
                // Patched Base
                let fb = (b0 >> 1) & 0x1f;
                let width = fb_decode_width(fb);
                let b1 = *bytes.get(at).ok_or("corrupt")?;
                at += 1;
                let run = ((((b0 & 1) as usize) << 8) | (b1 as usize)) + 1;
                let b2 = *bytes.get(at).ok_or("corrupt")?;
                at += 1;
                let bw = (((b2 >> 5) & 0x07) as usize) + 1;
                let pw = fb_decode_width(b2 & 0x1f);
                let b3 = *bytes.get(at).ok_or("corrupt")?;
                at += 1;
                let pgw = (((b3 >> 5) & 0x07) as usize) + 1;
                let pll = (b3 & 0x1f) as usize;
                let end = at.checked_add(bw).ok_or("corrupt")?;
                let base_slice = bytes.get(at..end).ok_or("corrupt")?;
                at = end;
                let mut base_raw = 0u64;
                for &b in base_slice {
                    base_raw = (base_raw << 8) | u64::from(b);
                }
                let sign_mask = 1u64 << (bw * 8 - 1);
                let base = if (base_raw & sign_mask) != 0 {
                    -((base_raw & !sign_mask) as i64)
                } else {
                    base_raw as i64
                };
                let mut vals = read_bitpacked(bytes, &mut at, width, run)?;
                // ORC rounds patch entry width UP to the nearest fixed bit width.
                let patch_bits = closest_fixed_bits((pgw as u8).saturating_add(pw));
                let patches = read_bitpacked(bytes, &mut at, patch_bits, pll)?;
                let patch_mask = if pw >= 64 { u64::MAX } else { (1u64 << pw) - 1 };
                let mut idx = 0usize;
                for p in patches {
                    let gap = (p >> pw) as usize;
                    let patch_val = p & patch_mask;
                    idx = idx.saturating_add(gap);
                    if let Some(slot) = vals.get_mut(idx) {
                        *slot |= patch_val << width;
                    }
                }
                let take = run.min(count - out.len());
                for &v in &vals[..take] {
                    out.push(base.wrapping_add(v as i64));
                }
            }
            _ => {
                // Delta
                let fb = (b0 >> 1) & 0x1f;
                let width = if fb == 0 { 0 } else { fb_decode_width(fb) };
                let b1 = *bytes.get(at).ok_or("corrupt")?;
                at += 1;
                let run = ((((b0 & 1) as usize) << 8) | (b1 as usize)) + 1;
                let first_raw = read_uvarint(bytes, &mut at)?;
                let first = if signed {
                    zigzag_decode(first_raw)
                } else {
                    first_raw as i64
                };
                let delta_base_raw = read_uvarint(bytes, &mut at)?;
                let delta_base = zigzag_decode(delta_base_raw);
                let take = run.min(count - out.len());
                if take > 0 {
                    out.push(first);
                }
                if run > 1 {
                    let second = first.wrapping_add(delta_base);
                    if take > 1 {
                        out.push(second);
                    }
                    if width == 0 {
                        let mut cur = second;
                        for i in 2..run {
                            cur = cur.wrapping_add(delta_base);
                            if i < take {
                                out.push(cur);
                            }
                        }
                    } else {
                        let deltas = read_bitpacked(bytes, &mut at, width, run - 2)?;
                        let mut cur = second;
                        let step_sign = if delta_base < 0 { -1i64 } else { 1i64 };
                        for (i, d) in deltas.into_iter().enumerate() {
                            cur = cur.wrapping_add((d as i64).wrapping_mul(step_sign));
                            if i + 2 < take {
                                out.push(cur);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn decode_ints(
    bytes: &[u8],
    count: usize,
    signed: bool,
    enc: ColumnEncodingKind,
    budget: &mut Budget<'_>,
) -> Result<Zeroizing<Vec<i64>>, Reason> {
    match enc {
        ColumnEncodingKind::Direct | ColumnEncodingKind::Dictionary => {
            decode_int_rle_v1(bytes, count, signed, budget)
        }
        ColumnEncodingKind::DirectV2 | ColumnEncodingKind::DictionaryV2 => {
            decode_int_rle_v2(bytes, count, signed, budget)
        }
        ColumnEncodingKind::Unknown(_) => Err("unsupported"),
    }
}

// --- Column materialization ---

enum ColumnData {
    Bool {
        present: Option<Vec<bool>>,
        values: Vec<bool>,
    },
    Int {
        present: Option<Vec<bool>>,
        values: Zeroizing<Vec<i64>>,
    },
    Float {
        present: Option<Vec<bool>>,
        values: Zeroizing<Vec<f32>>,
    },
    Double {
        present: Option<Vec<bool>>,
        values: Zeroizing<Vec<f64>>,
    },
    Decimal {
        present: Option<Vec<bool>>,
        values: Zeroizing<Vec<i128>>,
        scales: Zeroizing<Vec<i64>>,
    },
    Date {
        present: Option<Vec<bool>>,
        values: Zeroizing<Vec<i64>>,
    },
    Timestamp {
        present: Option<Vec<bool>>,
        secs: Zeroizing<Vec<i64>>,
        nanos: Zeroizing<Vec<i64>>,
    },
    String {
        present: Option<Vec<bool>>,
        values: Vec<Zeroizing<String>>,
    },
    DictString {
        present: Option<Vec<bool>>,
        dict: Vec<Zeroizing<String>>,
        indices: Zeroizing<Vec<i64>>,
    },
    Binary {
        present: Option<Vec<bool>>,
        values: Vec<Zeroizing<Vec<u8>>>,
    },
    Struct {
        present: Option<Vec<bool>>,
        fields: Vec<(String, usize)>,
    },
    List {
        present: Option<Vec<bool>>,
        lengths: Vec<usize>,
        elem_col: usize,
    },
    Map {
        present: Option<Vec<bool>>,
        lengths: Vec<usize>,
        key_col: usize,
        val_col: usize,
    },
    Union {
        present: Option<Vec<bool>>,
        tags: Vec<u8>,
        variants: Vec<usize>,
    },
    Empty,
}

struct StripeStreams {
    data: Vec<(usize, StreamKind, Zeroizing<Vec<u8>>)>,
}

impl StripeStreams {
    fn get(&self, col: usize, kind: StreamKind) -> Option<&[u8]> {
        self.data
            .iter()
            .find(|(c, k, _)| *c == col && *k == kind)
            .map(|(_, _, b)| b.as_slice())
    }
}

fn count_present(present: &Option<Vec<bool>>, total: usize) -> usize {
    match present {
        Some(p) => p.iter().filter(|&&v| v).count(),
        None => total,
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_column(
    types: &[OrcType],
    encodings: &[ColumnEncoding],
    streams: &StripeStreams,
    col: usize,
    rows: usize,
    out: &mut [Option<ColumnData>],
    budget: &mut Budget<'_>,
    depth: usize,
) -> Result<(), Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("unsupported");
    }
    let ty = types.get(col).ok_or("corrupt")?;
    let col_enc = encodings.get(col).copied().unwrap_or(ColumnEncoding {
        kind: ColumnEncodingKind::DirectV2,
        dictionary_size: 0,
    });
    let enc = col_enc.kind;
    let present = match streams.get(col, StreamKind::Present) {
        Some(p) => Some(decode_bool_rle(p, rows, budget)?),
        None => None,
    };
    let n_non_null = count_present(&present, rows);
    let data = match ty.kind {
        TypeKind::Boolean => {
            let values = match streams.get(col, StreamKind::Data) {
                Some(d) => decode_bool_rle(d, n_non_null, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 1)?;
                    vec![false; n_non_null]
                }
            };
            ColumnData::Bool { present, values }
        }
        TypeKind::Byte => {
            let values = match streams.get(col, StreamKind::Data) {
                Some(d) => {
                    let raw = decode_byte_rle(d, n_non_null, budget)?;
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(raw.iter().map(|&b| i64::from(b as i8)).collect())
                }
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            ColumnData::Int { present, values }
        }
        TypeKind::Short | TypeKind::Int | TypeKind::Long => {
            let values = match streams.get(col, StreamKind::Data) {
                Some(d) => decode_ints(d, n_non_null, true, enc, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            ColumnData::Int { present, values }
        }
        TypeKind::Date => {
            let values = match streams.get(col, StreamKind::Data) {
                Some(d) => decode_ints(d, n_non_null, true, enc, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            ColumnData::Date { present, values }
        }
        TypeKind::Float => {
            budget.charge_elements(n_non_null, 4)?;
            let mut values = Zeroizing::new(Vec::with_capacity(n_non_null.min(4096)));
            if let Some(d) = streams.get(col, StreamKind::Data) {
                let mut at = 0usize;
                for _ in 0..n_non_null {
                    let end = at.checked_add(4).ok_or("corrupt")?;
                    let b = d.get(at..end).ok_or("corrupt")?;
                    values.push(f32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                    at = end;
                }
            }
            ColumnData::Float { present, values }
        }
        TypeKind::Double => {
            budget.charge_elements(n_non_null, 8)?;
            let mut values = Zeroizing::new(Vec::with_capacity(n_non_null.min(4096)));
            if let Some(d) = streams.get(col, StreamKind::Data) {
                let mut at = 0usize;
                for _ in 0..n_non_null {
                    let end = at.checked_add(8).ok_or("corrupt")?;
                    let b = d.get(at..end).ok_or("corrupt")?;
                    values.push(f64::from_le_bytes([
                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                    ]));
                    at = end;
                }
            }
            ColumnData::Double { present, values }
        }
        TypeKind::Decimal => {
            budget.charge_elements(n_non_null, 16)?;
            let mut values = Zeroizing::new(Vec::with_capacity(n_non_null.min(4096)));
            if let Some(d) = streams.get(col, StreamKind::Data) {
                let mut at = 0usize;
                for _ in 0..n_non_null {
                    let mut raw = 0u128;
                    for shift in (0..133).step_by(7) {
                        let b = *d.get(at).ok_or("corrupt")?;
                        at += 1;
                        if shift < 128 {
                            raw |= u128::from(b & 0x7f) << shift;
                        }
                        if b & 0x80 == 0 {
                            break;
                        }
                    }
                    let signed = ((raw >> 1) as i128) ^ -((raw & 1) as i128);
                    values.push(signed);
                }
            }
            let scales = match streams.get(col, StreamKind::Secondary) {
                Some(s) => {
                    let sc = decode_ints(s, n_non_null, true, enc, budget)?;
                    for &v in sc.iter() {
                        if v < 0 || v > MAX_DECIMAL_SCALE as i64 {
                            return Err("unsupported");
                        }
                    }
                    sc
                }
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![i64::from(ty.scale); n_non_null])
                }
            };
            ColumnData::Decimal {
                present,
                values,
                scales,
            }
        }
        TypeKind::Timestamp | TypeKind::TimestampInstant => {
            let secs = match streams.get(col, StreamKind::Data) {
                Some(d) => decode_ints(d, n_non_null, true, enc, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            let nanos = match streams.get(col, StreamKind::Secondary) {
                Some(s) => decode_ints(s, n_non_null, false, enc, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            ColumnData::Timestamp {
                present,
                secs,
                nanos,
            }
        }
        TypeKind::String | TypeKind::Varchar | TypeKind::Char => match enc {
            ColumnEncodingKind::Dictionary | ColumnEncodingKind::DictionaryV2 => {
                let dict_data = streams.get(col, StreamKind::DictionaryData).unwrap_or(&[]);
                let lens_raw = streams.get(col, StreamKind::Length).unwrap_or(&[]);
                let dict_size = col_enc.dictionary_size;
                let mut dict = Vec::with_capacity(dict_size.min(4096));
                if dict_size > 0 {
                    let lens = decode_ints(lens_raw, dict_size, false, enc, budget)?;
                    let mut at = 0usize;
                    for &l in lens.iter() {
                        let l = usize::try_from(l).map_err(|_| "corrupt")?;
                        let end = at.checked_add(l).ok_or("corrupt")?;
                        let slice = dict_data.get(at..end).ok_or("corrupt")?;
                        budget.charge(slice.len())?;
                        dict.push(Zeroizing::new(String::from_utf8_lossy(slice).into_owned()));
                        at = end;
                    }
                }
                let indices = match streams.get(col, StreamKind::Data) {
                    Some(d) => decode_ints(d, n_non_null, false, enc, budget)?,
                    None => Zeroizing::new(Vec::new()),
                };
                for &idx in indices.iter() {
                    let i = usize::try_from(idx).map_err(|_| "corrupt")?;
                    if i >= dict.len() {
                        return Err("corrupt");
                    }
                }
                ColumnData::DictString {
                    present,
                    dict,
                    indices,
                }
            }
            _ => {
                let raw = streams.get(col, StreamKind::Data).unwrap_or(&[]);
                let lens = match streams.get(col, StreamKind::Length) {
                    Some(l) => decode_ints(l, n_non_null, false, enc, budget)?,
                    None => {
                        budget.charge_elements(n_non_null, 8)?;
                        Zeroizing::new(vec![0; n_non_null])
                    }
                };
                let mut vals = Vec::with_capacity(n_non_null.min(4096));
                let mut at = 0usize;
                for &l in lens.iter() {
                    let l = usize::try_from(l).map_err(|_| "corrupt")?;
                    let end = at.checked_add(l).ok_or("corrupt")?;
                    let slice = raw.get(at..end).ok_or("corrupt")?;
                    budget.charge(slice.len())?;
                    vals.push(Zeroizing::new(String::from_utf8_lossy(slice).into_owned()));
                    at = end;
                }
                ColumnData::String {
                    present,
                    values: vals,
                }
            }
        },
        TypeKind::Binary => {
            let raw = streams.get(col, StreamKind::Data).unwrap_or(&[]);
            let lens = match streams.get(col, StreamKind::Length) {
                Some(l) => decode_ints(l, n_non_null, false, enc, budget)?,
                None => {
                    budget.charge_elements(n_non_null, 8)?;
                    Zeroizing::new(vec![0; n_non_null])
                }
            };
            let mut vals = Vec::with_capacity(n_non_null.min(4096));
            let mut at = 0usize;
            for &l in lens.iter() {
                let l = usize::try_from(l).map_err(|_| "corrupt")?;
                let end = at.checked_add(l).ok_or("corrupt")?;
                let slice = raw.get(at..end).ok_or("corrupt")?;
                budget.charge(slice.len())?;
                vals.push(Zeroizing::new(slice.to_vec()));
                at = end;
            }
            ColumnData::Binary {
                present,
                values: vals,
            }
        }
        TypeKind::Struct => {
            budget.charge_elements(n_non_null, VALUE_COST)?;
            let mut fields = Vec::with_capacity(ty.subtypes.len());
            for (i, &child) in ty.subtypes.iter().enumerate() {
                decode_column(
                    types,
                    encodings,
                    streams,
                    child,
                    n_non_null,
                    out,
                    budget,
                    depth + 1,
                )?;
                let name = ty
                    .field_names
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| format!("col_{i}"));
                fields.push((name, child));
            }
            ColumnData::Struct { present, fields }
        }
        TypeKind::List => {
            let lens = match streams.get(col, StreamKind::Length) {
                Some(l) => decode_ints(l, n_non_null, false, enc, budget)?
                    .iter()
                    .map(|&v| usize::try_from(v).map_err(|_| "corrupt"))
                    .collect::<Result<Vec<_>, _>>()?,
                None => vec![0; n_non_null],
            };
            let total_elems = lens
                .iter()
                .try_fold(0usize, |acc, &l| acc.checked_add(l))
                .ok_or("limit_size")?;
            budget.charge_elements(total_elems, VALUE_COST)?;
            let elem_col = *ty.subtypes.first().ok_or("corrupt")?;
            decode_column(
                types,
                encodings,
                streams,
                elem_col,
                total_elems,
                out,
                budget,
                depth + 1,
            )?;
            ColumnData::List {
                present,
                lengths: lens,
                elem_col,
            }
        }
        TypeKind::Map => {
            let lens = match streams.get(col, StreamKind::Length) {
                Some(l) => decode_ints(l, n_non_null, false, enc, budget)?
                    .iter()
                    .map(|&v| usize::try_from(v).map_err(|_| "corrupt"))
                    .collect::<Result<Vec<_>, _>>()?,
                None => vec![0; n_non_null],
            };
            let total_entries = lens
                .iter()
                .try_fold(0usize, |acc, &l| acc.checked_add(l))
                .ok_or("limit_size")?;
            budget.charge_elements(total_entries, VALUE_COST)?;
            let key_col = *ty.subtypes.first().ok_or("corrupt")?;
            let val_col = *ty.subtypes.get(1).ok_or("corrupt")?;
            decode_column(
                types,
                encodings,
                streams,
                key_col,
                total_entries,
                out,
                budget,
                depth + 1,
            )?;
            decode_column(
                types,
                encodings,
                streams,
                val_col,
                total_entries,
                out,
                budget,
                depth + 1,
            )?;
            ColumnData::Map {
                present,
                lengths: lens,
                key_col,
                val_col,
            }
        }
        TypeKind::Union => {
            let tags = match streams.get(col, StreamKind::Data) {
                Some(d) => decode_byte_rle(d, n_non_null, budget)?.to_vec(),
                None => {
                    budget.charge_elements(n_non_null, 1)?;
                    vec![0; n_non_null]
                }
            };
            let mut counts = vec![0usize; ty.subtypes.len()];
            for &t in &tags {
                if let Some(c) = counts.get_mut(t as usize) {
                    *c += 1;
                }
            }
            for (i, &child) in ty.subtypes.iter().enumerate() {
                decode_column(
                    types,
                    encodings,
                    streams,
                    child,
                    counts[i],
                    out,
                    budget,
                    depth + 1,
                )?;
            }
            ColumnData::Union {
                present,
                tags,
                variants: ty.subtypes.clone(),
            }
        }
        TypeKind::Unknown(_) => ColumnData::Empty,
    };
    if let Some(slot) = out.get_mut(col) {
        *slot = Some(data);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn format_cell(
    cols: &[Option<ColumnData>],
    col: usize,
    cursors: &mut [usize],
    non_null_cursors: &mut [usize],
    budget: &mut RowBudget<'_>,
    out: &mut String,
    blob: &mut impl FnMut(&mut RowBudget<'_>, &[u8], &mut String) -> Result<(), Reason>,
    depth: usize,
) -> Result<(), Reason> {
    if depth > MAX_SCHEMA_DEPTH {
        return Ok(());
    }
    let Some(Some(data)) = cols.get(col) else {
        return Ok(());
    };
    let row_idx = cursors[col];
    cursors[col] = row_idx + 1;
    let is_present = match data {
        ColumnData::Bool { present, .. }
        | ColumnData::Int { present, .. }
        | ColumnData::Float { present, .. }
        | ColumnData::Double { present, .. }
        | ColumnData::Decimal { present, .. }
        | ColumnData::Date { present, .. }
        | ColumnData::Timestamp { present, .. }
        | ColumnData::String { present, .. }
        | ColumnData::DictString { present, .. }
        | ColumnData::Binary { present, .. }
        | ColumnData::Struct { present, .. }
        | ColumnData::List { present, .. }
        | ColumnData::Map { present, .. }
        | ColumnData::Union { present, .. } => present
            .as_ref()
            .is_none_or(|p| p.get(row_idx).copied().unwrap_or(false)),
        ColumnData::Empty => false,
    };
    if !is_present {
        return Ok(());
    }
    let val_idx = non_null_cursors[col];
    non_null_cursors[col] = val_idx + 1;
    match data {
        ColumnData::Bool { values, .. } => {
            if let Some(&v) = values.get(val_idx) {
                budget.push_str(out, if v { "true" } else { "false" })?;
            }
        }
        ColumnData::Int { values, .. } => {
            if let Some(&v) = values.get(val_idx) {
                budget.write_display(out, v)?;
            }
        }
        ColumnData::Float { values, .. } => {
            if let Some(&v) = values.get(val_idx) {
                budget.write_display(out, v)?;
            }
        }
        ColumnData::Double { values, .. } => {
            if let Some(&v) = values.get(val_idx) {
                budget.write_display(out, v)?;
            }
        }
        ColumnData::Decimal { values, scales, .. } => {
            if let Some(&v) = values.get(val_idx) {
                let scale = scales.get(val_idx).copied().unwrap_or(0).max(0) as usize;
                budget.format_i128_decimal(v, scale, out)?;
            }
        }
        ColumnData::Date { values, .. } => {
            if let Some(&d) = values.get(val_idx) {
                budget.format_date(d, out)?;
            }
        }
        ColumnData::Timestamp { secs, nanos, .. } => {
            if let Some(&s) = secs.get(val_idx) {
                let unix_secs = s.saturating_add(ORC_EPOCH_OFFSET_SECS);
                let enc_ns = nanos.get(val_idx).copied().unwrap_or(0) as u64;
                let zeros = (enc_ns & 0x07) as u32;
                // Per ORC spec: when zeros > 0, multiplier is 10^(zeros + 1).
                let mult = if zeros == 0 {
                    1u64
                } else {
                    10u64.saturating_pow(zeros + 1)
                };
                let ns = (enc_ns >> 3).saturating_mul(mult);
                let ms = unix_secs
                    .saturating_mul(1000)
                    .saturating_add((ns / 1_000_000) as i64);
                budget.format_timestamp_millis(ms, out)?;
            }
        }
        ColumnData::String { values, .. } => {
            if let Some(s) = values.get(val_idx) {
                budget.push_sanitized(out, s)?;
            }
        }
        ColumnData::DictString { dict, indices, .. } => {
            if let Some(&idx) = indices.get(val_idx)
                && let Some(s) = usize::try_from(idx).ok().and_then(|u| dict.get(u))
            {
                budget.push_sanitized(out, s)?;
            }
        }
        ColumnData::Binary { values, .. } => {
            if let Some(b) = values.get(val_idx) {
                blob(budget, b, out)?;
            }
        }
        ColumnData::Struct { fields, .. } => {
            budget.push_char(out, '{')?;
            for (i, (name, child)) in fields.iter().enumerate() {
                if i > 0 {
                    budget.push_str(out, ", ")?;
                }
                budget.push_sanitized(out, name)?;
                budget.push_str(out, ": ")?;
                format_cell(
                    cols,
                    *child,
                    cursors,
                    non_null_cursors,
                    budget,
                    out,
                    blob,
                    depth + 1,
                )?;
            }
            budget.push_char(out, '}')?;
        }
        ColumnData::List {
            lengths, elem_col, ..
        } => {
            let len = lengths.get(val_idx).copied().unwrap_or(0);
            budget.push_char(out, '[')?;
            for i in 0..len {
                if i > 0 {
                    budget.push_str(out, ", ")?;
                }
                format_cell(
                    cols,
                    *elem_col,
                    cursors,
                    non_null_cursors,
                    budget,
                    out,
                    blob,
                    depth + 1,
                )?;
            }
            budget.push_char(out, ']')?;
        }
        ColumnData::Map {
            lengths,
            key_col,
            val_col,
            ..
        } => {
            let len = lengths.get(val_idx).copied().unwrap_or(0);
            budget.push_char(out, '{')?;
            for i in 0..len {
                if i > 0 {
                    budget.push_str(out, ", ")?;
                }
                format_cell(
                    cols,
                    *key_col,
                    cursors,
                    non_null_cursors,
                    budget,
                    out,
                    blob,
                    depth + 1,
                )?;
                budget.push_str(out, ": ")?;
                format_cell(
                    cols,
                    *val_col,
                    cursors,
                    non_null_cursors,
                    budget,
                    out,
                    blob,
                    depth + 1,
                )?;
            }
            budget.push_char(out, '}')?;
        }
        ColumnData::Union { tags, variants, .. } => {
            if let Some(&tag) = tags.get(val_idx)
                && let Some(&child) = variants.get(tag as usize)
            {
                format_cell(
                    cols,
                    child,
                    cursors,
                    non_null_cursors,
                    budget,
                    out,
                    blob,
                    depth + 1,
                )?;
            }
        }
        ColumnData::Empty => {}
    }
    Ok(())
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    if bytes.len() < 5 {
        walker.skip(path, "corrupt");
        return;
    }
    let ps_len = *bytes.last().unwrap_or(&0) as usize;
    let ps_end = bytes.len() - 1;
    let Some(ps_start) = ps_end.checked_sub(ps_len) else {
        walker.skip(path, "corrupt");
        return;
    };
    let ps = match parse_postscript(&bytes[ps_start..ps_end]) {
        Ok(ps) => ps,
        Err(reason) => {
            walker.skip(path, reason);
            return;
        }
    };
    let Some(footer_start) = ps_start.checked_sub(ps.footer_len) else {
        walker.skip(path, "corrupt");
        return;
    };
    let footer_raw = match decompress_stream(
        walker,
        ps.compression,
        ps.block_size,
        &bytes[footer_start..ps_start],
    ) {
        Ok(buf) => buf,
        Err(reason) => {
            walker.skip(path, reason);
            return;
        }
    };
    let footer = match parse_footer(&footer_raw) {
        Ok(f) => f,
        Err(reason) => {
            walker.skip(path, reason);
            return;
        }
    };

    let root = &footer.types[0];
    let top_cols: Vec<usize> = if root.kind == TypeKind::Struct {
        root.subtypes.clone()
    } else {
        vec![0]
    };
    let header = if root.kind == TypeKind::Struct {
        root.field_names
            .iter()
            .map(|n| n.replace(['\t', '\n', '\r', '\0'], " "))
            .collect::<Vec<_>>()
            .join("\t")
    } else {
        "value".to_string()
    };

    let address = join(path, "rows");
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

    for stripe in &footer.stripes {
        // Start from `stripe.offset` (NOT offset + index_len): StripeFooter lists
        // ROW_INDEX and BLOOM_FILTER streams first, which are skipped below.
        let Some(stripe_start) = usize::try_from(stripe.offset).ok() else {
            walker.note_skipped(&address, "corrupt");
            continue;
        };
        let Some(footer_start) = stripe
            .offset
            .checked_add(stripe.index_len)
            .and_then(|v| v.checked_add(stripe.data_len))
            .and_then(|v| usize::try_from(v).ok())
        else {
            walker.note_skipped(&address, "corrupt");
            continue;
        };
        let Some(footer_end) =
            footer_start.checked_add(usize::try_from(stripe.footer_len).unwrap_or(usize::MAX))
        else {
            walker.note_skipped(&address, "corrupt");
            continue;
        };
        let Some(sf_slice) = bytes.get(footer_start..footer_end) else {
            walker.note_skipped(&address, "corrupt");
            continue;
        };
        let sf_raw = match decompress_stream(walker, ps.compression, ps.block_size, sf_slice) {
            Ok(buf) => buf,
            Err(r @ ("limit_size" | "limit_ratio" | "unsupported")) => {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            Err(_) => {
                walker.note_skipped(&address, "corrupt");
                continue;
            }
        };
        let sf = match parse_stripe_footer(&sf_raw) {
            Ok(sf) => sf,
            Err(_) => {
                walker.note_skipped(&address, "corrupt");
                continue;
            }
        };

        let mut cur = stripe_start;
        let mut streams = StripeStreams { data: Vec::new() };
        let mut stripe_err: Option<Reason> = None;
        for si in &sf.streams {
            let Some(end) = cur.checked_add(si.length) else {
                stripe_err = Some("corrupt");
                break;
            };
            if matches!(
                si.kind,
                StreamKind::RowIndex | StreamKind::BloomFilter | StreamKind::BloomFilterUtf8
            ) {
                cur = end;
                continue;
            }
            let Some(raw) = bytes.get(cur..end) else {
                stripe_err = Some("corrupt");
                break;
            };
            cur = end;
            match decompress_stream(walker, ps.compression, ps.block_size, raw) {
                Ok(buf) => streams.data.push((si.column, si.kind, buf)),
                Err(r @ ("limit_size" | "limit_ratio" | "unsupported")) => {
                    flush(walker, &mut chunk, &mut first_line, line);
                    walker.skip(&address, r);
                    return;
                }
                Err(r) => {
                    stripe_err = Some(r);
                    break;
                }
            }
        }
        if let Some(r) = stripe_err {
            walker.note_skipped(&address, r);
            continue;
        }

        let nrows = match usize::try_from(stripe.num_rows) {
            Ok(n) => n,
            Err(_) => {
                walker.note_skipped(&address, "corrupt");
                continue;
            }
        };
        let mut cols: Vec<Option<ColumnData>> = (0..footer.types.len()).map(|_| None).collect();
        let decode_res = {
            let mut budget = Budget {
                row: RowBudget::new(&mut walker.bytes_left),
            };
            if root.kind == TypeKind::Struct {
                let mut ok = Ok(());
                for &c in &top_cols {
                    if let Err(r) = decode_column(
                        &footer.types,
                        &sf.columns,
                        &streams,
                        c,
                        nrows,
                        &mut cols,
                        &mut budget,
                        1,
                    ) {
                        ok = Err(r);
                        break;
                    }
                }
                ok
            } else {
                decode_column(
                    &footer.types,
                    &sf.columns,
                    &streams,
                    0,
                    nrows,
                    &mut cols,
                    &mut budget,
                    0,
                )
            }
        };
        if let Err(r) = decode_res {
            if matches!(r, "limit_size" | "limit_ratio" | "unsupported") {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            walker.note_skipped(&address, r);
            continue;
        }

        let mut cursors = vec![0usize; footer.types.len()];
        let mut non_null_cursors = vec![0usize; footer.types.len()];
        for _ in 0..nrows {
            let row_start = chunk.len();
            line = line.saturating_add(1);
            let mut row_budget = RowBudget::new(&mut walker.bytes_left);
            let mut row_res = Ok(());
            for (i, &c) in top_cols.iter().enumerate() {
                if i > 0
                    && let Err(r) = row_budget.push_char(&mut chunk, '\t')
                {
                    row_res = Err(r);
                    break;
                }
                let col_num = i + 1;
                let mut blob = |b: &mut RowBudget<'_>, raw: &[u8], text: &mut String| {
                    attachments.handle_blob(b, &address, line, col_num, raw, text)
                };
                if let Err(r) = format_cell(
                    &cols,
                    c,
                    &mut cursors,
                    &mut non_null_cursors,
                    &mut row_budget,
                    &mut chunk,
                    &mut blob,
                    0,
                ) {
                    row_res = Err(r);
                    break;
                }
            }
            if let Ok(()) = row_res
                && let Err(r) = row_budget.push_char(&mut chunk, '\n')
            {
                row_res = Err(r);
            }
            if let Err(r) = row_res {
                chunk.truncate(row_start);
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            let written = chunk.len() - row_start;
            if written < ROW_COST
                && let Err(r) = walker.charge(ROW_COST - written)
            {
                flush(walker, &mut chunk, &mut first_line, line);
                walker.skip(&address, r);
                return;
            }
            if chunk.len() >= CHUNK_BYTES {
                flush(walker, &mut chunk, &mut first_line, line);
            }
        }
    }

    flush(walker, &mut chunk, &mut first_line, line);
    attachments.flush(walker, path, &address, depth);
}
