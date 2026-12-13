//! Video metadata analyzer for MP4, MOV, M4V, and M4A (ISO BMFF / QuickTime).
//!
//! Reads `moov` -> `udta` / `meta` (`keys`/`ilst`) and XMP `uuid` boxes without
//! reading or decoding `mdat` media frames.

use std::path::Path;

use veripii_core::ScanUnit;

use super::image_meta::{IsoBoxIter, MAX_META_BYTES, MetaOut, parse_xmp_xml};
use super::{Reason, Walker, join};

const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

const VIDEO_BRANDS: &[&[u8; 4]] = &[
    b"mp41", b"mp42", b"isom", b"iso2", b"iso5", b"iso6", b"avc1", b"M4V ", b"M4A ", b"M4P ",
    b"qt  ", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
];

pub(super) fn is_video(path: &Path, head: &[u8]) -> bool {
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let major = &head[8..12];
        if VIDEO_BRANDS.iter().any(|b| *b == major) {
            return true;
        }
        let ftyp_end = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let end = ftyp_end.min(head.len());
        let mut off = 16usize;
        while off + 4 <= end {
            let brand = &head[off..off + 4];
            if VIDEO_BRANDS.iter().any(|b| *b == brand) {
                return true;
            }
            off += 4;
        }
    }
    let is_mov = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("mov"));
    if is_mov && head.len() >= 8 {
        let size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let typ = &head[4..8];
        return (size >= 8 || size == 1)
            && matches!(
                typ,
                b"moov" | b"wide" | b"free" | b"skip" | b"mdat" | b"pnot"
            );
    }
    false
}

fn qt_atom_label(typ: &[u8; 4]) -> Option<&'static str> {
    match typ {
        b"\xA9xyz" => Some("Location"),
        b"\xA9mak" => Some("Make"),
        b"\xA9mod" => Some("Model"),
        b"\xA9swr" => Some("Software"),
        b"\xA9too" => Some("Encoder"),
        b"\xA9ART" => Some("Artist"),
        b"\xA9nam" => Some("Title"),
        b"\xA9alb" => Some("Album"),
        b"\xA9cmt" => Some("Comment"),
        b"\xA9day" => Some("Date"),
        b"\xA9aut" => Some("Author"),
        b"\xA9cpy" => Some("Copyright"),
        b"\xA9des" | b"desc" => Some("Description"),
        b"\xA9inf" => Some("Info"),
        b"cprt" => Some("Copyright"),
        b"aART" => Some("AlbumArtist"),
        b"ownr" => Some("Owner"),
        b"apID" => Some("AppleID"),
        b"purd" => Some("PurchaseDate"),
        _ => None,
    }
}

/// Decodes a QuickTime user data text atom (`[len u16][lang u16][text]` or raw UTF-8).
fn decode_qt_text(payload: &[u8]) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let slice = if payload.len() >= 4 {
        let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if len > 0 && 4 + len <= payload.len() {
            &payload[4..4 + len]
        } else {
            payload
        }
    } else {
        payload
    };
    let s = String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

/// Parses ISO 6709 string like `+37.7749-122.4194+010.000/` into `(lat, lon)`.
fn parse_iso6709(s: &str) -> Option<(f64, f64)> {
    let s = s.trim();
    if !(s.starts_with('+') || s.starts_with('-')) {
        return None;
    }
    let second_sign = s[1..].find(['+', '-'])? + 1;
    let lat_str = &s[..second_sign];
    let rest = &s[second_sign..];
    let end = rest[1..]
        .find(['+', '-', '/'])
        .map(|i| i + 1)
        .unwrap_or(rest.len());
    let lon_str = &rest[..end];
    let lat: f64 = lat_str.parse().ok()?;
    let lon: f64 = lon_str.parse().ok()?;
    if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
        Some((lat, lon))
    } else {
        None
    }
}

fn emit_kv(key: &str, val: &str, out: &mut MetaOut) {
    let trimmed = val.trim();
    if trimmed.is_empty() || out.is_full() {
        return;
    }
    if (key.contains("location") || key == "Location" || key.contains("ISO6709"))
        && let Some((lat, lon)) = parse_iso6709(trimmed)
    {
        let gps_line = format!("gps: {lat:.6}, {lon:.6}");
        out.push_line(&gps_line);
    }
    out.push_kv(key, trimmed);
}

/// Classic QuickTime `meta` may start with 4-byte FullBox header or directly with child boxes.
fn meta_children(payload: &[u8]) -> &[u8] {
    if payload.len() >= 12 && matches!(&payload[8..12], b"hdlr" | b"keys" | b"ilst") {
        &payload[4..]
    } else if payload.len() >= 8 && matches!(&payload[4..8], b"hdlr" | b"keys" | b"ilst") {
        payload
    } else if payload.len() > 4 {
        &payload[4..]
    } else {
        &[]
    }
}

fn parse_keys(payload: &[u8]) -> Vec<String> {
    if payload.len() < 8 {
        return Vec::new();
    }
    let count = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let mut keys = Vec::with_capacity(count.min(256));
    let mut pos = 8usize;
    for _ in 0..count.min(4096) {
        let Some(len_bytes) = payload.get(pos..pos + 4) else {
            break;
        };
        let key_size =
            u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        if key_size < 8 || pos.saturating_add(key_size) > payload.len() {
            break;
        }
        let name = String::from_utf8_lossy(&payload[pos + 8..pos + key_size]).into_owned();
        keys.push(name);
        pos += key_size;
    }
    keys
}

fn decode_ilst_data(data_payload: &[u8]) -> Option<String> {
    if data_payload.len() <= 8 {
        return None;
    }
    let typ = u32::from_be_bytes([
        data_payload[0],
        data_payload[1],
        data_payload[2],
        data_payload[3],
    ]);
    let raw = &data_payload[8..];
    match typ {
        1 => {
            let s = String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        }
        2 => {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            let s = String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        }
        _ => None,
    }
}

fn parse_meta_box(payload: &[u8], out: &mut MetaOut) {
    let children = meta_children(payload);
    let mut keys: Vec<String> = Vec::new();
    let mut ilst_slice: Option<&[u8]> = None;

    let mut iter = IsoBoxIter::new(children);
    while let Some((typ, body, _)) = iter.next() {
        match &typ {
            b"keys" => keys = parse_keys(body),
            b"ilst" => ilst_slice = Some(body),
            _ => {}
        }
    }

    let Some(ilst) = ilst_slice else {
        return;
    };
    let mut items = IsoBoxIter::new(ilst);
    for _ in 0..4096 {
        if out.is_full() {
            break;
        }
        let Some((item_typ, item_body, _)) = items.next() else {
            break;
        };
        let key_idx = u32::from_be_bytes(item_typ) as usize;
        let freeform_name = if &item_typ == b"----" {
            let mut mean = String::new();
            let mut name = String::new();
            let mut subs = IsoBoxIter::new(item_body);
            while let Some((styp, sbody, _)) = subs.next() {
                if &styp == b"mean" && sbody.len() > 4 {
                    mean = String::from_utf8_lossy(&sbody[4..]).into_owned();
                } else if &styp == b"name" && sbody.len() > 4 {
                    name = String::from_utf8_lossy(&sbody[4..]).into_owned();
                }
            }
            if name.is_empty() {
                None
            } else if mean.is_empty() {
                Some(name)
            } else {
                Some(format!("{mean}:{name}"))
            }
        } else {
            None
        };

        let key_name = if let Some(n) = freeform_name {
            n
        } else if key_idx >= 1 && key_idx <= keys.len() {
            keys[key_idx - 1].clone()
        } else if let Some(label) = qt_atom_label(&item_typ) {
            label.to_string()
        } else {
            continue;
        };

        let mut subs = IsoBoxIter::new(item_body);
        while let Some((styp, sbody, _)) = subs.next() {
            if &styp == b"data"
                && let Some(val) = decode_ilst_data(sbody)
            {
                emit_kv(&key_name, &val, out);
            }
        }
    }
}

fn parse_udta_box(payload: &[u8], out: &mut MetaOut) {
    let mut iter = IsoBoxIter::new(payload);
    for _ in 0..4096 {
        if out.is_full() {
            break;
        }
        let Some((typ, body, _)) = iter.next() else {
            break;
        };
        match &typ {
            b"meta" => parse_meta_box(body, out),
            b"XMP_" => parse_xmp_xml(body, out),
            b"uuid" if body.starts_with(&XMP_UUID) => parse_xmp_xml(&body[16..], out),
            b"loci" if body.len() > 7 => {
                // FullBox (4) + lang (2) + NUL-terminated location name
                if let Some(nul) = body[6..].iter().position(|&b| b == 0) {
                    let place = String::from_utf8_lossy(&body[6..6 + nul]);
                    emit_kv("Location", &place, out);
                }
            }
            _ => {
                if let Some(label) = qt_atom_label(&typ)
                    && let Some(val) = decode_qt_text(body)
                {
                    emit_kv(label, &val, out);
                }
            }
        }
    }
}

fn walk_video_boxes(slice: &[u8], depth: usize, out: &mut MetaOut) {
    if depth >= 8 || out.is_full() {
        return;
    }
    let mut iter = IsoBoxIter::new(slice);
    for _ in 0..4096 {
        if out.is_full() {
            break;
        }
        let Some((typ, body, _)) = iter.next() else {
            break;
        };
        match &typ {
            b"moov" => walk_video_boxes(body, depth + 1, out),
            b"udta" => parse_udta_box(body, out),
            b"meta" => parse_meta_box(body, out),
            b"uuid" if body.starts_with(&XMP_UUID) => parse_xmp_xml(&body[16..], out),
            _ => {}
        }
    }
}

impl Walker {
    pub(super) fn video_meta(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let limit = self.bytes_left.min(MAX_META_BYTES as u64) as usize;
        let mut meta_out = MetaOut::new(limit);
        walk_video_boxes(bytes, 0, &mut meta_out);
        let (out, meta_truncated) = meta_out.into_parts();

        // Video/audio media streams themselves are binary.
        self.note_skipped(path, "binary");
        if meta_truncated {
            self.note_skipped(&join(path, "metadata"), "limit_size");
        }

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
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use veripii_core::ScanUnit;

    use crate::container::expand;

    fn atom(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + body.len());
        b.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        b.extend_from_slice(typ);
        b.extend_from_slice(body);
        b
    }

    #[test]
    fn mp4_extracts_udta_gps_and_device_metadata() {
        let ftyp = atom(b"ftyp", b"isom\x00\x00\x02\x00isommp42");
        let xyz_str = b"+37.7749-122.4194+010.000/";
        let mut xyz_payload = Vec::new();
        xyz_payload.extend_from_slice(&(xyz_str.len() as u16).to_be_bytes());
        xyz_payload.extend_from_slice(&0x15C7u16.to_be_bytes());
        xyz_payload.extend_from_slice(xyz_str);

        let mut mod_payload = Vec::new();
        let model = b"iPhone 16 Pro";
        mod_payload.extend_from_slice(&(model.len() as u16).to_be_bytes());
        mod_payload.extend_from_slice(&0u16.to_be_bytes());
        mod_payload.extend_from_slice(model);

        let mut art_payload = Vec::new();
        let artist = b"alice@acme.com";
        art_payload.extend_from_slice(&(artist.len() as u16).to_be_bytes());
        art_payload.extend_from_slice(&0u16.to_be_bytes());
        art_payload.extend_from_slice(artist);

        let mut udta_body = Vec::new();
        udta_body.extend_from_slice(&atom(b"\xA9xyz", &xyz_payload));
        udta_body.extend_from_slice(&atom(b"\xA9mod", &mod_payload));
        udta_body.extend_from_slice(&atom(b"\xA9ART", &art_payload));

        let moov = atom(b"moov", &atom(b"udta", &udta_body));
        let mdat = atom(b"mdat", &[0u8; 64]);

        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&moov);
        mp4.extend_from_slice(&mdat);

        let units = expand(Path::new("clip.mp4"), None, &mp4);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("video metadata text unit");
        assert!(meta.contains("gps: 37.774900, -122.419400"), "meta={meta}");
        assert!(meta.contains("Model: iPhone 16 Pro"), "meta={meta}");
        assert!(meta.contains("Artist: alice@acme.com"), "meta={meta}");
    }

    #[test]
    fn mov_extracts_quicktime_keys_ilst_location_and_make() {
        let ftyp = atom(b"ftyp", b"qt  \x00\x00\x02\x00qt  ");

        // keys box (FullBox: 4 bytes flags + 4 bytes count=2)
        let mut keys_body = vec![0u8; 4];
        keys_body.extend_from_slice(&2u32.to_be_bytes());
        for k in [
            "com.apple.quicktime.location.ISO6709",
            "com.apple.quicktime.make",
        ] {
            keys_body.extend_from_slice(&((8 + k.len()) as u32).to_be_bytes());
            keys_body.extend_from_slice(b"mdta");
            keys_body.extend_from_slice(k.as_bytes());
        }

        // ilst box: item 1 and item 2
        let mut d1 = vec![0, 0, 0, 1, 0, 0, 0, 0];
        d1.extend_from_slice(b"+55.7558+037.6173+144.000/");
        let item1 = atom(&1u32.to_be_bytes(), &atom(b"data", &d1));

        let mut d2 = vec![0, 0, 0, 1, 0, 0, 0, 0];
        d2.extend_from_slice(b"Apple");
        let item2 = atom(&2u32.to_be_bytes(), &atom(b"data", &d2));

        let mut ilst_body = Vec::new();
        ilst_body.extend_from_slice(&item1);
        ilst_body.extend_from_slice(&item2);

        let mut meta_body = vec![0u8; 4]; // FullBox
        meta_body.extend_from_slice(&atom(b"keys", &keys_body));
        meta_body.extend_from_slice(&atom(b"ilst", &ilst_body));

        let moov = atom(b"moov", &atom(b"meta", &meta_body));
        let mut mov = Vec::new();
        mov.extend_from_slice(&ftyp);
        mov.extend_from_slice(&moov);

        let units = expand(Path::new("iphone.mov"), None, &mov);
        let meta = units
            .iter()
            .find_map(|u| match u {
                ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .expect("mov metadata text unit");
        assert!(meta.contains("gps: 55.755800, 37.617300"), "meta={meta}");
        assert!(
            meta.contains("com.apple.quicktime.make: Apple"),
            "meta={meta}"
        );
    }
}
