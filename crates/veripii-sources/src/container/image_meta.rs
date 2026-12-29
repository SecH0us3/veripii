//! Image metadata analyzer for JPEG, PNG, WebP, TIFF, GIF, HEIC/HEIF, and AVIF.
//!
//! Extracts EXIF, IPTC, XMP, and text chunks (`COM`, `tEXt`, `zTXt`, `iTXt`, `eXIf`)
//! without decoding pixel data.

use std::collections::HashSet;
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::ocr::{self, OcrOutcome};
use super::{Reason, Walker, join};

const MAX_IFD_DEPTH: usize = 4;
pub(super) const MAX_META_BYTES: usize = 2 * 1024 * 1024;

pub(super) struct MetaOut {
    buf: Zeroizing<String>,
    limit: usize,
    truncated: bool,
}

impl MetaOut {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            buf: Zeroizing::new(String::new()),
            limit,
            truncated: false,
        }
    }

    pub(super) fn is_full(&self) -> bool {
        self.truncated
    }

    pub(super) fn push_str(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        let remain = self.limit.saturating_sub(self.buf.len());
        if s.len() > remain {
            let mut take = remain;
            while take > 0 && !s.is_char_boundary(take) {
                take -= 1;
            }
            self.buf.push_str(&s[..take]);
            self.truncated = true;
            return;
        }
        self.buf.push_str(s);
    }

    pub(super) fn push_line(&mut self, s: &str) {
        self.push_str(s);
        if !self.truncated {
            self.push_str("\n");
        }
    }

    pub(super) fn push_kv(&mut self, key: &str, val: &str) {
        self.push_str(key);
        self.push_str(": ");
        self.push_str(val);
        if !self.truncated {
            self.push_str("\n");
        }
    }

    pub(super) fn into_parts(self) -> (Zeroizing<String>, bool) {
        (self.buf, self.truncated)
    }
}

fn exif_tag_name(tag: u16) -> Option<&'static str> {
    match tag {
        0x010E => Some("ImageDescription"),
        0x010F => Some("Make"),
        0x0110 => Some("Model"),
        0x0131 => Some("Software"),
        0x0132 => Some("DateTime"),
        0x013B => Some("Artist"),
        0x8298 => Some("Copyright"),
        0x9003 => Some("DateTimeOriginal"),
        0x9286 => Some("UserComment"),
        0x9C9B => Some("XPTitle"),
        0x9C9C => Some("XPComment"),
        0x9C9D => Some("XPAuthor"),
        0x9C9E => Some("XPKeywords"),
        0x9C9F => Some("XPSubject"),
        0xA430 => Some("CameraOwnerName"),
        0xA431 => Some("BodySerialNumber"),
        _ => None,
    }
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn read_rational(data: &[u8], off: usize, le: bool) -> Option<f64> {
    let num = read_u32(data, off, le)? as f64;
    let den = read_u32(data, off + 4, le)? as f64;
    if den == 0.0 { None } else { Some(num / den) }
}

fn decode_utf16_slice(raw: &[u8], le: bool) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .trim()
        .to_string()
}

fn extract_tiff_value(
    tiff: &[u8],
    le: bool,
    tag: u16,
    typ: u16,
    count: u32,
    val_off: usize,
) -> Option<String> {
    let elem_size: usize = match typ {
        1 | 2 | 7 => 1, // BYTE, ASCII, UNDEFINED
        3 => 2,         // SHORT
        _ => return None,
    };
    let total = usize::try_from(count).ok()?.checked_mul(elem_size)?;
    if total == 0 || total > 65_536 {
        return None;
    }
    let bytes = if total <= 4 {
        tiff.get(val_off..val_off + total)?
    } else {
        let ptr = read_u32(tiff, val_off, le)? as usize;
        tiff.get(ptr..ptr.checked_add(total)?)?
    };

    if matches!(tag, 0x9C9B..=0x9C9F) && typ == 1 {
        let s = decode_utf16_slice(bytes, true);
        return (!s.is_empty()).then_some(s);
    }

    if tag == 0x9286 && bytes.len() >= 8 {
        let prefix = &bytes[..8];
        let body = &bytes[8..];
        let s = if prefix == b"UNICODE\0" {
            decode_utf16_slice(body, le)
        } else {
            String::from_utf8_lossy(body)
                .trim_end_matches('\0')
                .trim()
                .to_string()
        };
        return (!s.is_empty()).then_some(s);
    }

    if typ == 2 {
        let s = String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        return (!s.is_empty()).then_some(s);
    }
    None
}

fn parse_gps_ifd(tiff: &[u8], ifd_off: usize, le: bool, out: &mut MetaOut) {
    let Some(count) = read_u16(tiff, ifd_off, le) else {
        return;
    };
    let mut lat_ref: Option<char> = None;
    let mut lon_ref: Option<char> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;

    for i in 0..count.min(64) as usize {
        let entry = ifd_off + 2 + i * 12;
        let Some(tag) = read_u16(tiff, entry, le) else {
            break;
        };
        let Some(typ) = read_u16(tiff, entry + 2, le) else {
            break;
        };
        let Some(cnt) = read_u32(tiff, entry + 4, le) else {
            break;
        };
        match tag {
            0x0001 if typ == 2 && cnt >= 1 => {
                if let Some(&b) = tiff.get(entry + 8) {
                    lat_ref = Some((b as char).to_ascii_uppercase());
                }
            }
            0x0003 if typ == 2 && cnt >= 1 => {
                if let Some(&b) = tiff.get(entry + 8) {
                    lon_ref = Some((b as char).to_ascii_uppercase());
                }
            }
            0x0002 | 0x0004 if typ == 5 && cnt == 3 => {
                let Some(ptr) = read_u32(tiff, entry + 8, le).map(|v| v as usize) else {
                    continue;
                };
                if let (Some(d), Some(m), Some(s)) = (
                    read_rational(tiff, ptr, le),
                    read_rational(tiff, ptr + 8, le),
                    read_rational(tiff, ptr + 16, le),
                ) {
                    let deg = d + m / 60.0 + s / 3600.0;
                    if tag == 0x0002 {
                        lat = Some(deg);
                    } else {
                        lon = Some(deg);
                    }
                }
            }
            _ => {}
        }
    }

    if let (Some(mut la), Some(mut lo)) = (lat, lon) {
        if lat_ref == Some('S') {
            la = -la;
        }
        if lon_ref == Some('W') {
            lo = -lo;
        }
        let gps_line = format!("gps: {la:.6}, {lo:.6}");
        out.push_line(&gps_line);
    }
}

fn extract_tiff_raw_bytes(
    tiff: &[u8],
    le: bool,
    typ: u16,
    count: u32,
    val_off: usize,
    max_len: usize,
) -> Option<&[u8]> {
    let elem_size: usize = match typ {
        1 | 2 | 7 => 1, // BYTE, ASCII, UNDEFINED
        3 => 2,         // SHORT
        4 => 4,         // LONG
        _ => return None,
    };
    let total = usize::try_from(count).ok()?.checked_mul(elem_size)?;
    if total == 0 || total > max_len {
        return None;
    }
    if total <= 4 {
        tiff.get(val_off..val_off + total)
    } else {
        let ptr = read_u32(tiff, val_off, le)? as usize;
        tiff.get(ptr..ptr.checked_add(total)?)
    }
}

fn parse_ifd(
    tiff: &[u8],
    start_off: usize,
    le: bool,
    depth: usize,
    visited: &mut HashSet<usize>,
    seen_raw: &mut HashSet<(u16, u32)>,
    out: &mut MetaOut,
) {
    let mut ifd_off = start_off;
    for _ in 0..8 {
        if out.is_full() || depth >= MAX_IFD_DEPTH || ifd_off == 0 || !visited.insert(ifd_off) {
            break;
        }
        let Some(count) = read_u16(tiff, ifd_off, le) else {
            break;
        };
        let entries_len = count.min(256) as usize;
        for i in 0..entries_len {
            if out.is_full() {
                break;
            }
            let entry = ifd_off + 2 + i * 12;
            let Some(tag) = read_u16(tiff, entry, le) else {
                break;
            };
            let Some(typ) = read_u16(tiff, entry + 2, le) else {
                break;
            };
            let Some(cnt) = read_u32(tiff, entry + 4, le) else {
                break;
            };
            if tag == 0x8769 {
                if let Some(sub) = read_u32(tiff, entry + 8, le) {
                    parse_ifd(tiff, sub as usize, le, depth + 1, visited, seen_raw, out);
                }
                continue;
            }
            if tag == 0x8825 {
                if let Some(gps_off) = read_u32(tiff, entry + 8, le)
                    && seen_raw.insert((tag, gps_off))
                {
                    parse_gps_ifd(tiff, gps_off as usize, le, out);
                }
                continue;
            }
            if tag == 0x02BC {
                if let Some(ptr) = read_u32(tiff, entry + 8, le)
                    && seen_raw.insert((tag, ptr))
                    && let Some(raw) =
                        extract_tiff_raw_bytes(tiff, le, typ, cnt, entry + 8, 1_048_576)
                {
                    parse_xmp_xml(raw, out);
                }
                continue;
            }
            if tag == 0x83BB {
                if let Some(ptr) = read_u32(tiff, entry + 8, le)
                    && seen_raw.insert((tag, ptr))
                    && let Some(raw) =
                        extract_tiff_raw_bytes(tiff, le, typ, cnt, entry + 8, 1_048_576)
                {
                    if raw.starts_with(b"Photoshop 3.0\0") {
                        parse_photoshop_iptc(raw, out);
                    } else if raw.first() == Some(&0x1C) {
                        parse_iptc_naa(raw, out);
                    }
                }
                continue;
            }
            if let Some(name) = exif_tag_name(tag)
                && let Some(val) = extract_tiff_value(tiff, le, tag, typ, cnt, entry + 8)
            {
                out.push_kv(name, &val);
            }
        }
        let next_off_pos = ifd_off + 2 + (count as usize) * 12;
        ifd_off = read_u32(tiff, next_off_pos, le).unwrap_or(0) as usize;
    }
}

fn parse_tiff_exif(tiff: &[u8], out: &mut MetaOut) {
    let le = if tiff.starts_with(b"II\x2A\x00") {
        true
    } else if tiff.starts_with(b"MM\x00\x2A") {
        false
    } else {
        return;
    };
    let Some(ifd0) = read_u32(tiff, 4, le) else {
        return;
    };
    let mut visited = HashSet::new();
    let mut seen_raw = HashSet::new();
    parse_ifd(tiff, ifd0 as usize, le, 0, &mut visited, &mut seen_raw, out);
}

pub(super) fn parse_xmp_xml(xml: &[u8], out: &mut MetaOut) {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    loop {
        if out.is_full() {
            break;
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr in e.attributes().with_checks(false).flatten() {
                    if out.is_full() {
                        break;
                    }
                    let key: &str = attr.key.as_ref();
                    if key.starts_with("xmlns") {
                        continue;
                    }
                    if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
                        let v = val.trim();
                        if !v.is_empty() {
                            out.push_kv(key, v);
                        }
                    }
                }
            }
            Ok(Event::Text(t)) => {
                let text = t.xml10_content();
                let s = text.trim();
                if !s.is_empty() {
                    out.push_line(s);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
}

fn iptc_dataset_name(dataset: u8) -> Option<&'static str> {
    match dataset {
        5 => Some("ObjectName"),
        25 => Some("Keywords"),
        55 => Some("DateCreated"),
        80 => Some("Byline"),
        85 => Some("BylineTitle"),
        90 => Some("City"),
        92 => Some("Sublocation"),
        95 => Some("ProvinceState"),
        101 => Some("Country"),
        105 => Some("Headline"),
        110 => Some("Credit"),
        115 => Some("Source"),
        116 => Some("Copyright"),
        118 => Some("Contact"),
        120 => Some("Caption"),
        122 => Some("Writer"),
        _ => None,
    }
}

fn parse_iptc_naa(data: &[u8], out: &mut MetaOut) {
    let mut pos = 0usize;
    while pos + 5 <= data.len() && data[pos] == 0x1C && !out.is_full() {
        let record = data[pos + 1];
        let dataset = data[pos + 2];
        let len_raw = u16::from_be_bytes([data[pos + 3], data[pos + 4]]);
        pos += 5;
        let data_len = if len_raw & 0x8000 != 0 {
            let ext_bytes = (len_raw & 0x7FFF) as usize;
            if ext_bytes == 0 || ext_bytes > 4 || pos + ext_bytes > data.len() {
                break;
            }
            let mut val = 0usize;
            for &b in &data[pos..pos + ext_bytes] {
                val = (val << 8) | (b as usize);
            }
            pos += ext_bytes;
            val
        } else {
            len_raw as usize
        };
        let Some(end) = pos.checked_add(data_len) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if record == 2
            && let Some(name) = iptc_dataset_name(dataset)
        {
            let val = String::from_utf8_lossy(&data[pos..end]);
            let trimmed = val.trim_end_matches('\0').trim();
            if !trimmed.is_empty() {
                let key = format!("IPTC_{name}");
                out.push_kv(&key, trimmed);
            }
        }
        pos = end;
    }
}

fn parse_photoshop_iptc(data: &[u8], out: &mut MetaOut) {
    let mut pos = 0usize;
    while pos + 12 <= data.len() && !out.is_full() {
        if &data[pos..pos + 4] != b"8BIM" {
            break;
        }
        let res_id = u16::from_be_bytes([data[pos + 4], data[pos + 5]]);
        let name_len = data[pos + 6] as usize;
        let name_padded = (1 + name_len) + ((1 + name_len) & 1);
        let size_off = pos + 6 + name_padded;
        let Some(res_size) = read_u32(data, size_off, false).map(|v| v as usize) else {
            break;
        };
        let data_start = size_off + 4;
        let Some(data_end) = data_start.checked_add(res_size) else {
            break;
        };
        if data_end > data.len() {
            break;
        }
        if res_id == 0x0404 {
            parse_iptc_naa(&data[data_start..data_end], out);
        }
        pos = data_end + (res_size & 1);
    }
}

const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

const ISOBMFF_IMAGE_BRANDS: &[&[u8; 4]] = &[
    b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
];

pub(super) fn is_isobmff_image(head: &[u8]) -> bool {
    if head.len() < 12 || &head[4..8] != b"ftyp" {
        return false;
    }
    let major = &head[8..12];
    if ISOBMFF_IMAGE_BRANDS.iter().any(|b| *b == major) {
        return true;
    }
    let ftyp_end = read_u32(head, 0, false)
        .map(|s| (s as usize).min(head.len()))
        .unwrap_or(head.len());
    let mut off = 16usize;
    while off + 4 <= ftyp_end {
        let brand = &head[off..off + 4];
        if ISOBMFF_IMAGE_BRANDS.iter().any(|b| *b == brand) {
            return true;
        }
        off += 4;
    }
    false
}

pub(super) fn is_tiff(head: &[u8]) -> bool {
    head.starts_with(b"II\x2A\x00") || head.starts_with(b"MM\x00\x2A")
}

pub(super) fn is_gif(head: &[u8]) -> bool {
    head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a")
}

/// Extracts metadata text (EXIF/XMP/IPTC/tEXt/zTXt/iTXt/COM) from an encoded image
/// without invoking offline OCR.
pub fn extract_image_metadata_text(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let mut walker = Walker::for_metadata();
    let mut meta_out = MetaOut::new(MAX_META_BYTES);
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        walker.extract_jpeg(bytes, &mut meta_out);
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        walker.extract_png(bytes, &mut meta_out);
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        walker.extract_webp(bytes, &mut meta_out);
    } else if is_tiff(bytes) {
        parse_tiff_exif(bytes, &mut meta_out);
    } else if is_gif(bytes) {
        walker.extract_gif(bytes, &mut meta_out);
    } else if is_isobmff_image(bytes) {
        walker.extract_isobmff_image(bytes, &mut meta_out);
    } else {
        return None;
    }
    let (out, _) = meta_out.into_parts();
    (!out.trim().is_empty()).then_some(out)
}

impl Walker {
    pub(super) fn image_meta(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let limit = self.bytes_left.min(MAX_META_BYTES as u64) as usize;
        let mut meta_out = MetaOut::new(limit);
        if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            self.extract_jpeg(bytes, &mut meta_out);
        } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            self.extract_png(bytes, &mut meta_out);
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            self.extract_webp(bytes, &mut meta_out);
        } else if is_tiff(bytes) {
            parse_tiff_exif(bytes, &mut meta_out);
        } else if is_gif(bytes) {
            self.extract_gif(bytes, &mut meta_out);
        } else if is_isobmff_image(bytes) {
            self.extract_isobmff_image(bytes, &mut meta_out);
        }

        let (out, meta_truncated) = meta_out.into_parts();
        if !out.trim().is_empty() && !self.exhausted && self.take_entry(path) {
            self.charge(out.len())?;
            let address = join(path, "metadata");
            let location = self.location(&address, false);
            self.units.push(ScanUnit::Text {
                location,
                content: out.as_bytes().to_vec(),
                added_lines: None,
                csv_header: None,
            });
        }
        if meta_truncated {
            self.note_skipped(&join(path, "metadata"), "limit_size");
        }

        if self.exhausted {
            return Ok(());
        }

        if !ocr::ocr_enabled() {
            self.note_skipped(path, "binary");
            return Ok(());
        }

        match ocr::recognize_image_with_timeout(bytes, self.bytes_left, self.next_ocr_timeout()) {
            OcrOutcome::Text(text) => {
                if self.take_entry(path) {
                    self.charge(text.len())?;
                    let address = join(path, "ocr");
                    let location = self.location(&address, false);
                    self.units.push(ScanUnit::Text {
                        location,
                        content: text.to_vec(),
                        added_lines: None,
                        csv_header: None,
                    });
                }
            }
            OcrOutcome::Empty => {
                self.note_skipped(path, "binary");
            }
            OcrOutcome::Unavailable => {
                self.note_skipped(path, "ocr_unavailable");
            }
            OcrOutcome::Failed(reason) => {
                self.skip(&join(path, "ocr"), reason);
            }
        }
        Ok(())
    }

    fn extract_jpeg(&self, bytes: &[u8], out: &mut MetaOut) {
        let mut pos = 2usize;
        while pos + 2 <= bytes.len() && !out.is_full() {
            if bytes[pos] != 0xFF {
                break;
            }
            while pos < bytes.len() && bytes[pos] == 0xFF {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            let marker = bytes[pos];
            pos += 1;
            // EOI or SOS: stop before image scan data.
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            // Standalone markers (RST0..7, TEM) have no length field.
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                continue;
            }
            let Some(len) = bytes
                .get(pos..pos + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
            else {
                break;
            };
            if len < 2 || pos + len > bytes.len() {
                break;
            }
            let payload = &bytes[pos + 2..pos + len];
            if marker == 0xFE {
                let comment = String::from_utf8_lossy(payload);
                let trimmed = comment.trim_end_matches('\0').trim();
                if !trimmed.is_empty() {
                    out.push_kv("Comment", trimmed);
                }
            } else if marker == 0xE1 {
                if let Some(tiff) = payload.strip_prefix(b"Exif\0\0") {
                    parse_tiff_exif(tiff, out);
                } else if let Some(xmp) = payload.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
                    parse_xmp_xml(xmp, out);
                }
            } else if marker == 0xED
                && let Some(irb) = payload.strip_prefix(b"Photoshop 3.0\0")
            {
                parse_photoshop_iptc(irb, out);
            }
            pos += len;
        }
    }

    fn extract_png(&mut self, bytes: &[u8], out: &mut MetaOut) {
        let mut pos = 8usize;
        while pos + 12 <= bytes.len() && !out.is_full() {
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            let typ = &bytes[pos + 4..pos + 8];
            let data_start = pos + 8;
            let Some(data_end) = data_start.checked_add(len) else {
                break;
            };
            if data_end + 4 > bytes.len() {
                break;
            }
            let data = &bytes[data_start..data_end];
            match typ {
                b"tEXt" => {
                    if let Some(nul) = data.iter().position(|&b| b == 0) {
                        let key = String::from_utf8_lossy(&data[..nul]);
                        let val = String::from_utf8_lossy(&data[nul + 1..]);
                        if !val.trim().is_empty() {
                            out.push_kv(&key, val.trim());
                        }
                    }
                }
                b"zTXt" => {
                    if let Some(nul) = data.iter().position(|&b| b == 0)
                        && data.get(nul + 1) == Some(&0)
                    {
                        let key = String::from_utf8_lossy(&data[..nul]);
                        let compressed = &data[nul + 2..];
                        if let Ok(raw) = self.read(
                            flate2::read::ZlibDecoder::new(compressed),
                            compressed.len() as u64,
                        ) {
                            let val = String::from_utf8_lossy(&raw);
                            if !val.trim().is_empty() {
                                out.push_kv(&key, val.trim());
                            }
                        }
                    }
                }
                b"iTXt" => {
                    if let Some(nul1) = data.iter().position(|&b| b == 0)
                        && data.len() > nul1 + 3
                    {
                        let key = String::from_utf8_lossy(&data[..nul1]);
                        let comp_flag = data[nul1 + 1];
                        let comp_method = data[nul1 + 2];
                        let rest = &data[nul1 + 3..];
                        if let Some(nul2) = rest.iter().position(|&b| b == 0) {
                            let rest2 = &rest[nul2 + 1..];
                            if let Some(nul3) = rest2.iter().position(|&b| b == 0) {
                                let text_bytes = &rest2[nul3 + 1..];
                                let decoded = if comp_flag == 1 && comp_method == 0 {
                                    self.read(
                                        flate2::read::ZlibDecoder::new(text_bytes),
                                        text_bytes.len() as u64,
                                    )
                                    .ok()
                                } else {
                                    Some(Zeroizing::new(text_bytes.to_vec()))
                                };
                                if let Some(raw) = decoded {
                                    if key == "XML:com.adobe.xmp" {
                                        parse_xmp_xml(&raw, out);
                                    } else {
                                        let val = String::from_utf8_lossy(&raw);
                                        if !val.trim().is_empty() {
                                            out.push_kv(&key, val.trim());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                b"eXIf" => parse_tiff_exif(data, out),
                b"IEND" => break,
                _ => {}
            }
            pos = data_end + 4;
        }
    }

    fn extract_webp(&self, bytes: &[u8], out: &mut MetaOut) {
        let mut pos = 12usize;
        while pos + 8 <= bytes.len() && !out.is_full() {
            let fourcc = &bytes[pos..pos + 4];
            let size = u32::from_le_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]) as usize;
            let data_start = pos + 8;
            let Some(data_end) = data_start.checked_add(size) else {
                break;
            };
            if data_end > bytes.len() {
                break;
            }
            let data = &bytes[data_start..data_end];
            if fourcc == b"EXIF" {
                let tiff = data.strip_prefix(b"Exif\0\0").unwrap_or(data);
                parse_tiff_exif(tiff, out);
            } else if fourcc == b"XMP " {
                parse_xmp_xml(data, out);
            }
            pos = data_end + (size & 1);
        }
    }

    fn extract_gif(&self, bytes: &[u8], out: &mut MetaOut) {
        if bytes.len() < 13 {
            return;
        }
        let packed = bytes[10];
        let mut pos = 13usize;
        if packed & 0x80 != 0 {
            let gct_len = 3usize * (1usize << ((packed & 0x07) + 1));
            pos = pos.saturating_add(gct_len);
        }
        for _ in 0..10_000 {
            if pos >= bytes.len() || out.is_full() {
                break;
            }
            let block = bytes[pos];
            pos += 1;
            match block {
                0x3B => break, // Trailer
                0x2C => {
                    // Image Descriptor (9 bytes) + optional local color table + LZW min code size + sub-blocks
                    let Some(&img_packed) = bytes.get(pos + 8) else {
                        break;
                    };
                    pos += 9;
                    if img_packed & 0x80 != 0 {
                        let lct_len = 3usize * (1usize << ((img_packed & 0x07) + 1));
                        pos = pos.saturating_add(lct_len);
                    }
                    if pos >= bytes.len() {
                        break;
                    }
                    pos += 1; // LZW minimum code size
                    pos = skip_gif_subblocks(bytes, pos);
                }
                0x21 => {
                    let Some(&label) = bytes.get(pos) else {
                        break;
                    };
                    pos += 1;
                    match label {
                        0xFE => {
                            let (data, next) = read_gif_subblocks(bytes, pos, 1_048_576);
                            let s = String::from_utf8_lossy(&data);
                            let trimmed = s.trim_end_matches('\0').trim();
                            if !trimmed.is_empty() {
                                out.push_kv("Comment", trimmed);
                            }
                            pos = next;
                        }
                        0xFF => {
                            let Some(&app_len) = bytes.get(pos) else {
                                break;
                            };
                            pos += 1;
                            let app_end = pos.saturating_add(app_len as usize);
                            let Some(app_id) = bytes.get(pos..app_end) else {
                                break;
                            };
                            pos = app_end;
                            if app_id == b"XMP DataXMP" {
                                let (raw, next) = read_gif_subblocks(bytes, pos, 1_048_576);
                                // Adobe XMP GIF packets end with a 258-byte magic trailer starting with 0x01 0xFF 0xFE
                                let xml = if let Some(idx) =
                                    raw.windows(3).rposition(|w| w == [0x01, 0xFF, 0xFE])
                                {
                                    &raw[..idx]
                                } else {
                                    &raw[..]
                                };
                                parse_xmp_xml(xml, out);
                                pos = next;
                            } else {
                                pos = skip_gif_subblocks(bytes, pos);
                            }
                        }
                        0x01 => {
                            let Some(&hdr_len) = bytes.get(pos) else {
                                break;
                            };
                            pos = pos.saturating_add(1 + hdr_len as usize);
                            let (data, next) = read_gif_subblocks(bytes, pos, 1_048_576);
                            let s = String::from_utf8_lossy(&data);
                            let trimmed = s.trim_end_matches('\0').trim();
                            if !trimmed.is_empty() {
                                out.push_kv("PlainText", trimmed);
                            }
                            pos = next;
                        }
                        _ => {
                            let Some(&hdr_len) = bytes.get(pos) else {
                                break;
                            };
                            pos = pos.saturating_add(1 + hdr_len as usize);
                            pos = skip_gif_subblocks(bytes, pos);
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn extract_isobmff_image(&self, bytes: &[u8], out: &mut MetaOut) {
        let mut boxes = IsoBoxIter::new(bytes);
        while let Some((typ, payload, _full_start)) = boxes.next() {
            if out.is_full() {
                break;
            }
            if typ == *b"uuid" && payload.starts_with(&XMP_UUID) {
                parse_xmp_xml(&payload[16..], out);
            } else if typ == *b"meta" && payload.len() >= 4 {
                parse_isobmff_meta(&payload[4..], bytes, out);
            }
        }
    }
}

fn skip_gif_subblocks(bytes: &[u8], mut pos: usize) -> usize {
    for _ in 0..65_536 {
        let Some(&len) = bytes.get(pos) else {
            return bytes.len();
        };
        pos += 1;
        if len == 0 {
            return pos;
        }
        pos = pos.saturating_add(len as usize);
    }
    bytes.len()
}

fn read_gif_subblocks(
    bytes: &[u8],
    mut pos: usize,
    max_bytes: usize,
) -> (Zeroizing<Vec<u8>>, usize) {
    let mut out = Zeroizing::new(Vec::new());
    for _ in 0..65_536 {
        let Some(&len) = bytes.get(pos) else {
            return (out, bytes.len());
        };
        pos += 1;
        if len == 0 {
            return (out, pos);
        }
        let end = pos.saturating_add(len as usize);
        let Some(chunk) = bytes.get(pos..end) else {
            return (out, bytes.len());
        };
        if out.len() + chunk.len() <= max_bytes {
            out.extend_from_slice(chunk);
        }
        pos = end;
    }
    (out, bytes.len())
}

pub(super) struct IsoBoxIter<'a> {
    data: &'a [u8],
    pos: usize,
    base_offset: usize,
}

impl<'a> IsoBoxIter<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            base_offset: 0,
        }
    }

    pub(super) fn next(&mut self) -> Option<([u8; 4], &'a [u8], usize)> {
        if self.pos + 8 > self.data.len() {
            return None;
        }
        let size32 = read_u32(self.data, self.pos, false)? as u64;
        let typ: [u8; 4] = self.data[self.pos + 4..self.pos + 8].try_into().ok()?;
        let (box_size, header_len) = if size32 == 1 {
            let b: [u8; 8] = self
                .data
                .get(self.pos + 8..self.pos + 16)?
                .try_into()
                .ok()?;
            (u64::from_be_bytes(b), 16usize)
        } else if size32 == 0 {
            ((self.data.len() - self.pos) as u64, 8usize)
        } else {
            (size32, 8usize)
        };
        if box_size < header_len as u64 {
            self.pos = self.data.len();
            return None;
        }
        let box_size_usize = usize::try_from(box_size).ok()?;
        let end = self.pos.checked_add(box_size_usize)?;
        if end > self.data.len() {
            self.pos = self.data.len();
            return None;
        }
        let full_start = self.base_offset + self.pos;
        let payload = &self.data[self.pos + header_len..end];
        self.pos = end;
        Some((typ, payload, full_start))
    }
}

fn read_be_uint(data: &[u8], pos: &mut usize, byte_len: u8) -> Option<u64> {
    let n = byte_len as usize;
    if !matches!(n, 0 | 1 | 2 | 4 | 8) {
        return None;
    }
    let slice = data.get(*pos..*pos + n)?;
    *pos += n;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Option<String> {
    let rel = data.get(*pos..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[*pos..*pos + rel]).into_owned();
    *pos += rel + 1;
    Some(s)
}

fn parse_isobmff_meta(meta_children: &[u8], file_bytes: &[u8], out: &mut MetaOut) {
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum ItemKind {
        Exif,
        Xmp,
    }
    let mut kinds = std::collections::HashMap::<u32, ItemKind>::new();
    let mut iloc_slice: Option<&[u8]> = None;
    let mut idat_slice: Option<&[u8]> = None;

    let mut boxes = IsoBoxIter::new(meta_children);
    while let Some((typ, payload, _)) = boxes.next() {
        match &typ {
            b"iinf" if payload.len() >= 6 => {
                let version = payload[0];
                let (entry_count, mut pos) = if version == 0 {
                    let c = u16::from_be_bytes([payload[4], payload[5]]) as usize;
                    (c, 6usize)
                } else if payload.len() >= 8 {
                    let c = read_u32(payload, 4, false).unwrap_or(0) as usize;
                    (c, 8usize)
                } else {
                    continue;
                };
                let mut children = IsoBoxIter::new(&payload[pos..]);
                for _ in 0..entry_count.min(4096) {
                    let Some((ctyp, cpay, _)) = children.next() else {
                        break;
                    };
                    if &ctyp != b"infe" || cpay.len() < 8 {
                        continue;
                    }
                    let ver = cpay[0];
                    pos = 4;
                    if ver == 2 || ver == 3 {
                        let item_id = if ver == 2 {
                            let id = u16::from_be_bytes([cpay[pos], cpay[pos + 1]]) as u32;
                            pos += 2;
                            id
                        } else if let Some(id) = read_u32(cpay, pos, false) {
                            pos += 4;
                            id
                        } else {
                            continue;
                        };
                        pos += 2; // protection index
                        let Some(item_type) = cpay.get(pos..pos + 4) else {
                            continue;
                        };
                        pos += 4;
                        let _name = read_cstr(cpay, &mut pos);
                        if item_type == b"Exif" {
                            kinds.insert(item_id, ItemKind::Exif);
                        } else if item_type == b"mime" {
                            let content_type = read_cstr(cpay, &mut pos).unwrap_or_default();
                            if content_type.contains("rdf+xml") || content_type.contains("xmp") {
                                kinds.insert(item_id, ItemKind::Xmp);
                            }
                        }
                    }
                }
            }
            b"iloc" => iloc_slice = Some(payload),
            b"idat" => idat_slice = Some(payload),
            _ => {}
        }
    }

    let Some(iloc) = iloc_slice else {
        return;
    };
    if kinds.is_empty() || iloc.len() < 8 {
        return;
    }
    let version = iloc[0];
    let offset_size = iloc[4] >> 4;
    let length_size = iloc[4] & 0x0F;
    let base_offset_size = iloc[5] >> 4;
    let index_size = if version == 1 || version == 2 {
        iloc[5] & 0x0F
    } else {
        0
    };
    let mut pos = 6usize;
    let item_count = if version < 2 {
        let Some(b) = iloc.get(pos..pos + 2) else {
            return;
        };
        pos += 2;
        u16::from_be_bytes([b[0], b[1]]) as usize
    } else {
        let Some(c) = read_u32(iloc, pos, false) else {
            return;
        };
        pos += 4;
        c as usize
    };

    let mut seen_item_ids = HashSet::<u32>::new();
    let mut seen_item_extents = HashSet::<(ItemKind, u16, Vec<(usize, usize)>)>::new();

    for _ in 0..item_count.min(4096) {
        if out.is_full() {
            break;
        }
        let item_id = if version < 2 {
            let Some(b) = iloc.get(pos..pos + 2) else {
                break;
            };
            pos += 2;
            u16::from_be_bytes([b[0], b[1]]) as u32
        } else {
            let Some(id) = read_u32(iloc, pos, false) else {
                break;
            };
            pos += 4;
            id
        };
        let construction_method = if version == 1 || version == 2 {
            let Some(b) = iloc.get(pos..pos + 2) else {
                break;
            };
            pos += 2;
            u16::from_be_bytes([b[0], b[1]]) & 0x0F
        } else {
            0
        };
        let Some(dref_bytes) = iloc.get(pos..pos + 2) else {
            break;
        };
        let data_ref_idx = u16::from_be_bytes([dref_bytes[0], dref_bytes[1]]);
        pos += 2;
        let Some(base_offset) = read_be_uint(iloc, &mut pos, base_offset_size) else {
            break;
        };
        let Some(ext_bytes) = iloc.get(pos..pos + 2) else {
            break;
        };
        let extent_count = u16::from_be_bytes([ext_bytes[0], ext_bytes[1]]) as usize;
        pos += 2;

        let kind = kinds.get(&item_id).copied();
        let mut assembled = Zeroizing::new(Vec::new());
        let mut ok = kind.is_some()
            && seen_item_ids.insert(item_id)
            && data_ref_idx == 0
            && extent_count <= 64;
        let mut extent_spans = Vec::new();

        for _ in 0..extent_count {
            if read_be_uint(iloc, &mut pos, index_size).is_none() {
                ok = false;
                break;
            }
            let Some(ext_off) = read_be_uint(iloc, &mut pos, offset_size) else {
                ok = false;
                break;
            };
            let Some(ext_len) = read_be_uint(iloc, &mut pos, length_size) else {
                ok = false;
                break;
            };
            if !ok {
                continue;
            }
            let Some(off) = base_offset
                .checked_add(ext_off)
                .and_then(|v| usize::try_from(v).ok())
            else {
                ok = false;
                continue;
            };
            let Some(len) = usize::try_from(ext_len).ok() else {
                ok = false;
                continue;
            };
            if assembled.len().saturating_add(len) > MAX_META_BYTES {
                ok = false;
                continue;
            }
            extent_spans.push((off, len));
            let source = match construction_method {
                0 => file_bytes,
                1 => idat_slice.unwrap_or(&[]),
                _ => {
                    ok = false;
                    continue;
                }
            };
            if let Some(end) = off.checked_add(len)
                && let Some(slice) = source.get(off..end)
            {
                assembled.extend_from_slice(slice);
            } else {
                ok = false;
            }
        }

        if let (true, Some(kind)) = (ok, kind)
            && !assembled.is_empty()
            && seen_item_extents.insert((kind, construction_method, extent_spans))
        {
            match kind {
                ItemKind::Exif => {
                    if let Some(hdr_off) = read_u32(&assembled, 0, false) {
                        let start = 4usize.saturating_add(hdr_off as usize);
                        if let Some(body) = assembled.get(start..) {
                            let tiff = body.strip_prefix(b"Exif\0\0").unwrap_or(body);
                            parse_tiff_exif(tiff, out);
                        }
                    }
                }
                ItemKind::Xmp => parse_xmp_xml(&assembled, out),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use veripii_core::ScanUnit;

    use crate::container::expand;

    fn png_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = Vec::with_capacity(12 + data.len());
        c.extend_from_slice(&(data.len() as u32).to_be_bytes());
        c.extend_from_slice(typ);
        c.extend_from_slice(data);
        c.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC (not checked by parser)
        c
    }

    #[test]
    fn png_extracts_text_and_ztxt_metadata() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&png_chunk(b"tEXt", b"Author\0alice@acme.com"));

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"Phone +14155550199").unwrap();
        let compressed = enc.finish().unwrap();
        let mut ztxt = b"Comment\0\0".to_vec();
        ztxt.extend_from_slice(&compressed);
        png.extend_from_slice(&png_chunk(b"zTXt", &ztxt));
        png.extend_from_slice(&png_chunk(b"IEND", b""));

        let units = expand(Path::new("photo.png"), None, &png);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path.to_string_lossy().ends_with("metadata")
                    && String::from_utf8_lossy(content).contains("alice@acme.com")
                    && String::from_utf8_lossy(content).contains("+14155550199")
        )));
    }

    #[test]
    fn plain_png_without_metadata_emits_only_binary_skip() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&png_chunk(b"IHDR", &[0u8; 13]));
        png.extend_from_slice(&png_chunk(b"IEND", b""));
        let units = expand(Path::new("icon.png"), None, &png);
        assert!(!units.iter().any(|u| matches!(u, ScanUnit::Text { .. })));
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "binary"
        )));
    }

    #[test]
    fn jpeg_extracts_comment_and_exif_artist_and_gps() {
        // Build a minimal little-endian TIFF with Artist (0x013B) + GPSInfo (0x8825)
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II\x2A\x00");
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
        // IFD0: 2 entries -> 2 + 24 + 4 = 30 bytes -> ends at offset 38
        tiff.extend_from_slice(&2u16.to_le_bytes());
        // Entry 1: Artist (0x013B), ASCII(2), len 15, offset 38
        tiff.extend_from_slice(&0x013Bu16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&15u32.to_le_bytes());
        tiff.extend_from_slice(&38u32.to_le_bytes());
        // Entry 2: GPSInfo (0x8825), LONG(4), count 1, offset 53
        tiff.extend_from_slice(&0x8825u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&53u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        // Offset 38: Artist string (15 bytes)
        tiff.extend_from_slice(b"bob@acme.com\0\0\0");
        // Offset 53: GPS IFD: 4 entries -> 2 + 48 + 4 = 54 bytes -> ends at 107
        tiff.extend_from_slice(&4u16.to_le_bytes());
        // GPSLatitudeRef 'N'
        tiff.extend_from_slice(&0x0001u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&2u32.to_le_bytes());
        tiff.extend_from_slice(b"N\0\0\0");
        // GPSLatitude at 107
        tiff.extend_from_slice(&0x0002u16.to_le_bytes());
        tiff.extend_from_slice(&5u16.to_le_bytes());
        tiff.extend_from_slice(&3u32.to_le_bytes());
        tiff.extend_from_slice(&107u32.to_le_bytes());
        // GPSLongitudeRef 'W'
        tiff.extend_from_slice(&0x0003u16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&2u32.to_le_bytes());
        tiff.extend_from_slice(b"W\0\0\0");
        // GPSLongitude at 131
        tiff.extend_from_slice(&0x0004u16.to_le_bytes());
        tiff.extend_from_slice(&5u16.to_le_bytes());
        tiff.extend_from_slice(&3u32.to_le_bytes());
        tiff.extend_from_slice(&131u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        // Offset 107: 37 deg 46 min 30 sec
        for (n, d) in [(37u32, 1u32), (46, 1), (30, 1)] {
            tiff.extend_from_slice(&n.to_le_bytes());
            tiff.extend_from_slice(&d.to_le_bytes());
        }
        // Offset 131: 122 deg 25 min 9 sec
        for (n, d) in [(122u32, 1u32), (25, 1), (9, 1)] {
            tiff.extend_from_slice(&n.to_le_bytes());
            tiff.extend_from_slice(&d.to_le_bytes());
        }

        let mut jpeg = vec![0xFF, 0xD8];
        // COM marker
        let comment = b"owner carol@acme.com";
        jpeg.extend_from_slice(&[0xFF, 0xFE]);
        jpeg.extend_from_slice(&((comment.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(comment);
        // APP1 Exif
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&app1);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        let units = expand(Path::new("pic.jpg"), None, &jpeg);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("metadata unit");
        assert!(meta.contains("carol@acme.com"));
        assert!(meta.contains("Artist: bob@acme.com"));
        assert!(meta.contains("gps: 37.775000, -122.419167"));
    }

    #[test]
    fn webp_extracts_xmp_metadata() {
        let xmp = b"<x:xmpmeta><rdf:Description dc:creator=\"dave@acme.com\"/></x:xmpmeta>";
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&0u32.to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(b"XMP ");
        webp.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
        webp.extend_from_slice(xmp);
        if xmp.len() % 2 == 1 {
            webp.push(0);
        }

        let units = expand(Path::new("img.webp"), None, &webp);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { content, .. }
                if String::from_utf8_lossy(content).contains("dave@acme.com")
        )));
    }

    #[test]
    fn jpeg_extracts_iptc_app13_metadata() {
        let contact = b"photographer@example.com";
        let byline = b"Alice Example";
        let mut iptc = Vec::new();
        // Record 2, Dataset 80 (Byline)
        iptc.extend_from_slice(&[0x1C, 2, 80]);
        iptc.extend_from_slice(&(byline.len() as u16).to_be_bytes());
        iptc.extend_from_slice(byline);
        // Record 2, Dataset 118 (Contact)
        iptc.extend_from_slice(&[0x1C, 2, 118]);
        iptc.extend_from_slice(&(contact.len() as u16).to_be_bytes());
        iptc.extend_from_slice(contact);

        let mut irb = b"Photoshop 3.0\0".to_vec();
        irb.extend_from_slice(b"8BIM");
        irb.extend_from_slice(&0x0404u16.to_be_bytes());
        irb.extend_from_slice(&[0, 0]); // empty Pascal name + pad to even
        irb.extend_from_slice(&(iptc.len() as u32).to_be_bytes());
        irb.extend_from_slice(&iptc);
        if iptc.len() % 2 == 1 {
            irb.push(0);
        }

        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xED];
        jpeg.extend_from_slice(&((irb.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&irb);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        let units = expand(Path::new("photo.jpg"), None, &jpeg);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("metadata unit");
        assert!(meta.contains("IPTC_Byline: Alice Example"));
        assert!(meta.contains("IPTC_Contact: photographer@example.com"));
    }

    fn make_sample_tiff() -> Vec<u8> {
        let mut tiff = Vec::new();
        let xmp = b"<x:xmpmeta><rdf:Description dc:creator=\"xmp@acme.com\"/></x:xmpmeta>";
        let artist = b"tiff-artist@acme.com\0";
        tiff.extend_from_slice(b"II\x2A\x00");
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
        // 2 entries: 2 + 24 + 4 = 30 -> ends at 38
        tiff.extend_from_slice(&2u16.to_le_bytes());
        // Entry 1: Artist (0x013B)
        let artist_off = 38u32;
        tiff.extend_from_slice(&0x013Bu16.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&(artist.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&artist_off.to_le_bytes());
        // Entry 2: XMP (0x02BC)
        let xmp_off = artist_off + artist.len() as u32;
        tiff.extend_from_slice(&0x02BCu16.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        tiff.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&xmp_off.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(artist);
        tiff.extend_from_slice(xmp);
        tiff
    }

    #[test]
    fn tiff_extracts_exif_and_xmp_metadata() {
        let tiff = make_sample_tiff();
        let units = expand(Path::new("scan.tiff"), None, &tiff);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("tiff metadata");
        assert!(meta.contains("Artist: tiff-artist@acme.com"), "meta={meta}");
        assert!(meta.contains("xmp@acme.com"), "meta={meta}");
    }

    #[test]
    fn gif_extracts_comment_and_xmp_extension() {
        let mut gif = b"GIF89a".to_vec();
        // Logical screen descriptor (7 bytes, no GCT)
        gif.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]);
        // Comment extension (0x21 0xFE)
        let comment = b"gif-owner@acme.com";
        gif.extend_from_slice(&[0x21, 0xFE, comment.len() as u8]);
        gif.extend_from_slice(comment);
        gif.push(0);
        // XMP application extension (0x21 0xFF 11 "XMP DataXMP")
        let xmp = b"<x:xmpmeta><rdf:Description dc:rights=\"gif-xmp@acme.com\"/></x:xmpmeta>";
        gif.extend_from_slice(&[0x21, 0xFF, 11]);
        gif.extend_from_slice(b"XMP DataXMP");
        gif.push(xmp.len() as u8);
        gif.extend_from_slice(xmp);
        gif.push(0);
        // Trailer
        gif.push(0x3B);

        let units = expand(Path::new("anim.gif"), None, &gif);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("gif metadata");
        assert!(meta.contains("Comment: gif-owner@acme.com"), "meta={meta}");
        assert!(meta.contains("gif-xmp@acme.com"), "meta={meta}");
    }

    fn iso_box(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + body.len());
        b.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        b.extend_from_slice(typ);
        b.extend_from_slice(body);
        b
    }

    #[test]
    fn heic_and_avif_extract_exif_and_xmp_via_iinf_iloc() {
        let tiff = make_sample_tiff();
        let mut exif_item = vec![0, 0, 0, 0]; // exif_tiff_header_offset = 0
        exif_item.extend_from_slice(&tiff);
        let xmp_item =
            b"<x:xmpmeta><rdf:Description dc:creator=\"heic-user@acme.com\"/></x:xmpmeta>";

        // infe v2 for item 1 ("Exif") and item 2 ("mime" application/rdf+xml)
        let mut infe1 = vec![2, 0, 0, 0]; // v2 fullbox
        infe1.extend_from_slice(&1u16.to_be_bytes());
        infe1.extend_from_slice(&0u16.to_be_bytes());
        infe1.extend_from_slice(b"Exif");
        infe1.extend_from_slice(b"Exif\0");

        let mut infe2 = vec![2, 0, 0, 0];
        infe2.extend_from_slice(&2u16.to_be_bytes());
        infe2.extend_from_slice(&0u16.to_be_bytes());
        infe2.extend_from_slice(b"mime");
        infe2.extend_from_slice(b"XMP\0application/rdf+xml\0");

        let mut iinf_body = vec![0, 0, 0, 0]; // v0 fullbox
        iinf_body.extend_from_slice(&2u16.to_be_bytes());
        iinf_body.extend_from_slice(&iso_box(b"infe", &infe1));
        iinf_body.extend_from_slice(&iso_box(b"infe", &infe2));

        // idat holds exif_item followed by xmp_item (construction_method = 1)
        let mut idat_body = Vec::new();
        idat_body.extend_from_slice(&exif_item);
        let xmp_idat_off = idat_body.len() as u32;
        idat_body.extend_from_slice(xmp_item);

        // iloc v1: offset_size=4, length_size=4, base_offset_size=0, index_size=0
        let mut iloc_body = vec![1, 0, 0, 0, 0x44, 0x00];
        iloc_body.extend_from_slice(&2u16.to_be_bytes()); // item_count = 2
        // Item 1 (Exif in idat at 0)
        iloc_body.extend_from_slice(&1u16.to_be_bytes());
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // construction_method = 1 (idat)
        iloc_body.extend_from_slice(&0u16.to_be_bytes()); // dref
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // extent_count = 1
        iloc_body.extend_from_slice(&0u32.to_be_bytes()); // offset
        iloc_body.extend_from_slice(&(exif_item.len() as u32).to_be_bytes());
        // Item 2 (XMP in idat at xmp_idat_off)
        iloc_body.extend_from_slice(&2u16.to_be_bytes());
        iloc_body.extend_from_slice(&1u16.to_be_bytes()); // construction_method = 1 (idat)
        iloc_body.extend_from_slice(&0u16.to_be_bytes());
        iloc_body.extend_from_slice(&1u16.to_be_bytes());
        iloc_body.extend_from_slice(&xmp_idat_off.to_be_bytes());
        iloc_body.extend_from_slice(&(xmp_item.len() as u32).to_be_bytes());

        let mut meta_body = vec![0, 0, 0, 0]; // FullBox
        meta_body.extend_from_slice(&iso_box(b"iinf", &iinf_body));
        meta_body.extend_from_slice(&iso_box(b"iloc", &iloc_body));
        meta_body.extend_from_slice(&iso_box(b"idat", &idat_body));

        for (name, brand) in [("photo.heic", b"heic"), ("photo.avif", b"avif")] {
            let mut ftyp_body = brand.to_vec();
            ftyp_body.extend_from_slice(&0u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"mif1");
            let mut file = Vec::new();
            file.extend_from_slice(&iso_box(b"ftyp", &ftyp_body));
            file.extend_from_slice(&iso_box(b"meta", &meta_body));

            let units = expand(Path::new(name), None, &file);
            let meta = units
                .iter()
                .find_map(|u| match u {
                    ScanUnit::Text { content, .. } => {
                        Some(String::from_utf8_lossy(content).into_owned())
                    }
                    _ => None,
                })
                .expect("isobmff metadata");
            assert!(meta.contains("tiff-artist@acme.com"), "meta={meta}");
            assert!(meta.contains("heic-user@acme.com"), "meta={meta}");
        }
    }

    fn crc32_png(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn valid_png_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(typ);
        crc_input.extend_from_slice(data);
        let mut c = Vec::with_capacity(12 + data.len());
        c.extend_from_slice(&(data.len() as u32).to_be_bytes());
        c.extend_from_slice(&crc_input);
        c.extend_from_slice(&crc32_png(&crc_input).to_be_bytes());
        c
    }

    fn glyph_5x7(ch: char) -> [u8; 7] {
        match ch {
            '0' => [
                0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
            ],
            '1' => [
                0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
            ],
            '2' => [
                0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
            ],
            '3' => [
                0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
            ],
            '4' => [
                0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
            ],
            '5' => [
                0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
            ],
            '6' => [
                0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
            ],
            '8' => [
                0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
            ],
            _ => [0; 7],
        }
    }

    fn render_digits_png(text: &str) -> Vec<u8> {
        let scale = 6usize;
        let char_w = 5 * scale;
        let step_x = 7 * scale;
        let margin = 24usize;
        let width = margin * 2 + text.chars().count() * step_x;
        let height = margin * 2 + 7 * scale;
        let mut raw = Vec::with_capacity(height * (1 + width));
        for y in 0..height {
            raw.push(0); // filter type 0
            for x in 0..width {
                let mut black = false;
                if y >= margin && y < margin + 7 * scale && x >= margin {
                    let rx = x - margin;
                    let idx = rx / step_x;
                    let cx = rx % step_x;
                    if cx < char_w
                        && let Some(ch) = text.chars().nth(idx)
                    {
                        let gx = cx / scale;
                        let gy = (y - margin) / scale;
                        let bits = glyph_5x7(ch);
                        black = (bits[gy] >> (4 - gx)) & 1 == 1;
                    }
                }
                raw.push(if black { 0 } else { 255 });
            }
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let idat = enc.finish().unwrap();

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&(width as u32).to_be_bytes());
        ihdr.extend_from_slice(&(height as u32).to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(0); // grayscale
        ihdr.extend_from_slice(&[0, 0, 0]);

        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&valid_png_chunk(b"IHDR", &ihdr));
        png.extend_from_slice(&valid_png_chunk(b"IDAT", &idat));
        png.extend_from_slice(&valid_png_chunk(b"IEND", b""));
        png
    }

    #[test]
    fn ocr_reads_digits_from_png_when_local_backend_available() {
        let pan = concat!("45320151", "12830366");
        let png = render_digits_png(pan);
        let units = expand(Path::new("card.png"), None, &png);
        if units
            .iter()
            .any(|u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "ocr_unavailable"))
        {
            // No local tesseract/Vision on this host (e.g. minimal CI container).
            return;
        }
        let ocr_text = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text {
                    location, content, ..
                } if location.path == Path::new("card.png!/ocr") => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("expected card.png!/ocr text unit");
        let digits: String = ocr_text.chars().filter(char::is_ascii_digit).collect();
        assert!(
            digits.contains(pan),
            "expected OCR digits to contain {pan}, got {ocr_text:?}"
        );
    }

    #[test]
    fn repeated_tiff_xmp_and_heif_iloc_pointers_are_deduplicated_and_bounded() {
        use super::{MAX_META_BYTES, MetaOut, parse_isobmff_meta, parse_tiff_exif, parse_xmp_xml};

        // TIFF with 200 IFD0 entries all pointing to the same XMP block: deduplicated to 1 copy.
        let xmp = b"<x:xmpmeta><rdf:Description dc:creator=\"dup-xmp@acme.com\"/></x:xmpmeta>";
        let count = 200u16;
        let xmp_off = 8u32 + 2 + u32::from(count) * 12 + 4;
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II\x2A\x00");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&count.to_le_bytes());
        for _ in 0..count {
            tiff.extend_from_slice(&0x02BCu16.to_le_bytes());
            tiff.extend_from_slice(&1u16.to_le_bytes());
            tiff.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
            tiff.extend_from_slice(&xmp_off.to_le_bytes());
        }
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(xmp);

        let mut meta_out = MetaOut::new(MAX_META_BYTES);
        parse_tiff_exif(&tiff, &mut meta_out);
        let (buf, truncated) = meta_out.into_parts();
        assert!(!truncated);
        assert_eq!(buf.matches("dup-xmp@acme.com").count(), 1);

        // Distinct pointers exceeding MetaOut limit must stop at limit and mark truncated.
        let mut small_out = MetaOut::new(32);
        parse_xmp_xml(
            b"<x:xmpmeta><rdf:Description dc:a=\"1234567890\" dc:b=\"1234567890\" dc:c=\"1234567890\"/></x:xmpmeta>",
            &mut small_out,
        );
        let (small_buf, small_truncated) = small_out.into_parts();
        assert!(small_truncated);
        assert!(small_buf.len() <= 32);

        // HEIF with 100 distinct item_ids pointing to the same idat extent: emitted once.
        let mut iinf_body = vec![0, 0, 0, 0];
        iinf_body.extend_from_slice(&100u16.to_be_bytes());
        let mut iloc_body = vec![1, 0, 0, 0, 0x44, 0x00];
        iloc_body.extend_from_slice(&100u16.to_be_bytes());
        for id in 1..=100u16 {
            let mut infe = vec![2, 0, 0, 0];
            infe.extend_from_slice(&id.to_be_bytes());
            infe.extend_from_slice(&0u16.to_be_bytes());
            infe.extend_from_slice(b"mime");
            infe.extend_from_slice(b"XMP\0application/rdf+xml\0");
            iinf_body.extend_from_slice(&iso_box(b"infe", &infe));

            iloc_body.extend_from_slice(&id.to_be_bytes());
            iloc_body.extend_from_slice(&1u16.to_be_bytes()); // idat
            iloc_body.extend_from_slice(&0u16.to_be_bytes());
            iloc_body.extend_from_slice(&1u16.to_be_bytes());
            iloc_body.extend_from_slice(&0u32.to_be_bytes());
            iloc_body.extend_from_slice(&(xmp.len() as u32).to_be_bytes());
        }
        let mut meta_body = vec![0, 0, 0, 0];
        meta_body.extend_from_slice(&iso_box(b"iinf", &iinf_body));
        meta_body.extend_from_slice(&iso_box(b"iloc", &iloc_body));
        meta_body.extend_from_slice(&iso_box(b"idat", xmp));

        let mut heif_out = MetaOut::new(MAX_META_BYTES);
        parse_isobmff_meta(&meta_body[4..], &meta_body, &mut heif_out);
        let (heif_buf, heif_trunc) = heif_out.into_parts();
        assert!(!heif_trunc);
        assert_eq!(heif_buf.matches("dup-xmp@acme.com").count(), 1);
    }
}
