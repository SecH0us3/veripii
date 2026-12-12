//! Image metadata analyzer for JPEG, PNG, and WebP.
//!
//! Extracts EXIF, XMP, and text chunks (`COM`, `tEXt`, `zTXt`, `iTXt`, `eXIf`)
//! without decoding pixel data. Plain images without metadata emit nothing.

use std::fmt::Write;
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{Reason, Walker, join};

const MAX_IFD_DEPTH: usize = 4;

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

fn parse_gps_ifd(tiff: &[u8], ifd_off: usize, le: bool, out: &mut Zeroizing<String>) {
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
        let _ = writeln!(out, "gps: {la:.6}, {lo:.6}");
    }
}

fn parse_ifd(tiff: &[u8], ifd_off: usize, le: bool, depth: usize, out: &mut Zeroizing<String>) {
    if depth >= MAX_IFD_DEPTH {
        return;
    }
    let Some(count) = read_u16(tiff, ifd_off, le) else {
        return;
    };
    for i in 0..count.min(256) as usize {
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
                parse_ifd(tiff, sub as usize, le, depth + 1, out);
            }
            continue;
        }
        if tag == 0x8825 {
            if let Some(gps_off) = read_u32(tiff, entry + 8, le) {
                parse_gps_ifd(tiff, gps_off as usize, le, out);
            }
            continue;
        }
        if let Some(name) = exif_tag_name(tag)
            && let Some(val) = extract_tiff_value(tiff, le, tag, typ, cnt, entry + 8)
        {
            let _ = writeln!(out, "{name}: {val}");
        }
    }
}

fn parse_tiff_exif(tiff: &[u8], out: &mut Zeroizing<String>) {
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
    parse_ifd(tiff, ifd0 as usize, le, 0, out);
}

fn parse_xmp_xml(xml: &[u8], out: &mut Zeroizing<String>) {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr in e.attributes().with_checks(false).flatten() {
                    let key: &str = attr.key.as_ref();
                    if key.starts_with("xmlns") {
                        continue;
                    }
                    if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
                        let v = val.trim();
                        if !v.is_empty() {
                            let _ = writeln!(out, "{key}: {v}");
                        }
                    }
                }
            }
            Ok(Event::Text(t)) => {
                let text = t.xml10_content();
                let s = text.trim();
                if !s.is_empty() {
                    let _ = writeln!(out, "{s}");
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

fn parse_iptc_naa(data: &[u8], out: &mut Zeroizing<String>) {
    let mut pos = 0usize;
    while pos + 5 <= data.len() && data[pos] == 0x1C {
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
                let _ = writeln!(out, "IPTC_{name}: {trimmed}");
            }
        }
        pos = end;
    }
}

fn parse_photoshop_iptc(data: &[u8], out: &mut Zeroizing<String>) {
    let mut pos = 0usize;
    while pos + 12 <= data.len() {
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

impl Walker {
    pub(super) fn image_meta(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let mut out = Zeroizing::new(String::new());
        if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            self.extract_jpeg(bytes, &mut out);
        } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            self.extract_png(bytes, &mut out);
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            self.extract_webp(bytes, &mut out);
        }

        // Pixel data is never OCR'd, so the image body itself is always reported as skipped binary.
        self.note_skipped(path, "binary");

        if out.trim().is_empty() || self.exhausted {
            return Ok(());
        }
        if !self.take_entry(path) {
            return Ok(());
        }
        self.charge(out.len())?;
        let address = join(path, "metadata");
        let location = self.location(&address, false);
        self.units.push(ScanUnit::Text {
            location,
            content: out.as_bytes().to_vec(),
            added_lines: None,
            csv_header: None,
        });
        Ok(())
    }

    fn extract_jpeg(&self, bytes: &[u8], out: &mut Zeroizing<String>) {
        let mut pos = 2usize;
        while pos + 2 <= bytes.len() {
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
                    let _ = writeln!(out, "Comment: {trimmed}");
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

    fn extract_png(&mut self, bytes: &[u8], out: &mut Zeroizing<String>) {
        let mut pos = 8usize;
        while pos + 12 <= bytes.len() {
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
                            let _ = writeln!(out, "{key}: {}", val.trim());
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
                                let _ = writeln!(out, "{key}: {}", val.trim());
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
                                            let _ = writeln!(out, "{key}: {}", val.trim());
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

    fn extract_webp(&self, bytes: &[u8], out: &mut Zeroizing<String>) {
        let mut pos = 12usize;
        while pos + 8 <= bytes.len() {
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
}
