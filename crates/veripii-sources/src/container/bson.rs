//! Pure-Rust, zero-dependency MongoDB BSON (`.bson`, `mongodump`) reader.
//!
//! Parses a sequence of concatenated BSON documents in memory and emits one
//! `key=value` line per document so multi-field PII (name + email + phone)
//! triggers composite rules with field-name context preserved.

use std::path::Path;

use super::dump_sink::DumpSink;
use super::{Reason, Walker, is_container};

/// Maximum nesting depth for embedded BSON documents and arrays.
const MAX_BSON_DEPTH: usize = 64;
/// Longest dotted field name of a nested document.
const MAX_NAME_BYTES: usize = 1024;
/// Binary values up to this size are keys, hashes and the like.
const MAX_IDENTIFIER_BYTES: usize = 64;
/// Maximum documents emitted per file to guard against crafted floods.
const MAX_BSON_DOCS: usize = 500_000;

/// Returns `true` when `path` has a `.bson` extension and `head` begins with a
/// structurally plausible BSON document header (`int32 length >= 5`).
pub(super) fn is_bson(path: &Path, head: &[u8]) -> bool {
    let is_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bson"));
    if !is_ext || head.len() < 5 {
        return false;
    }
    let doc_len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if doc_len < 5 {
        return false;
    }
    let len = doc_len as usize;
    if len <= head.len() {
        head[len - 1] == 0
    } else {
        // First document is larger than `head`: verify first element type byte is a known BSON type.
        is_valid_bson_type(head[4])
    }
}

fn is_valid_bson_type(t: u8) -> bool {
    matches!(t, 0x01..=0x13 | 0x7F | 0xFF)
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    let mut sink = DumpSink::new(walker, path, "documents", bytes.len(), depth);
    let problem = read_documents(bytes, &mut sink);
    sink.finish(problem);
}

/// Reads every document it can and returns why something was left out.
fn read_documents(bytes: &[u8], sink: &mut DumpSink<'_>) -> Option<Reason> {
    let mut problem = None;
    let mut pos = 0usize;
    let mut docs_read = 0usize;
    while pos < bytes.len() {
        if docs_read == MAX_BSON_DOCS {
            return Some("limit_entries");
        }
        let Some(doc) = document_at(bytes, pos) else {
            return Some("corrupt");
        };
        let mut first = true;
        let parsed = parse_doc_body(&doc[4..doc.len() - 1], 0, "", false, &mut first, sink);
        if let Err(reason) = sink.end_record() {
            return Some(reason);
        }
        match parsed {
            Ok(()) => {}
            // The length is intact, so the next document can still be read.
            Err(reason @ ("corrupt" | "limit_depth")) => problem = Some(reason),
            Err(reason) => return Some(reason),
        }
        pos += doc.len();
        docs_read += 1;
    }
    problem
}

/// The document or array that starts at `pos`: its declared length, ending in NUL.
fn document_at(bytes: &[u8], pos: usize) -> Option<&[u8]> {
    let len = bytes.get(pos..pos.checked_add(4)?)?;
    let len = usize::try_from(i32::from_le_bytes([len[0], len[1], len[2], len[3]])).ok()?;
    let doc = bytes.get(pos..pos.checked_add(len)?)?;
    (len >= 5 && doc[len - 1] == 0).then_some(doc)
}

/// `1985-07-09` for a BSON UTC datetime in milliseconds (proleptic Gregorian).
fn date_of(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The digits of a finite decimal128 in its usual form; NaN, infinity and the
/// values too large for that form hold no number to report.
fn decimal_of(raw: u128) -> Option<String> {
    if (raw >> 125) & 0b11 == 0b11 {
        return None;
    }
    let exponent = i32::try_from((raw >> 113) & 0x3FFF).ok()? - 6176;
    let mut digits = (raw & ((1 << 113) - 1)).to_string();
    let places = usize::try_from(exponent.unsigned_abs()).ok()?;
    if places > 40 {
        digits = format!("{digits}E{exponent}");
    } else if exponent >= 0 {
        digits.push_str(&"0".repeat(places));
    } else {
        if digits.len() <= places {
            digits = "0".repeat(places + 1 - digits.len()) + &digits;
        }
        digits.insert(digits.len() - places, '.');
    }
    let sign = if raw >> 127 == 1 { "-" } else { "" };
    Some(format!("{sign}{digits}"))
}

/// `parent` is the dotted name of the enclosing field. Elements of an array
/// take the array's name, so `dob: [date]` reads as `dob=…`.
fn parse_doc_body(
    body: &[u8],
    depth: usize,
    parent: &str,
    in_array: bool,
    first: &mut bool,
    out: &mut DumpSink<'_>,
) -> Result<(), Reason> {
    if depth > MAX_BSON_DEPTH {
        return Err("limit_depth");
    }
    let mut pos = 0usize;
    while pos < body.len() {
        let elem_type = body[pos];
        pos += 1;
        let Some(nul_rel) = body[pos..].iter().position(|&b| b == 0) else {
            return Err("corrupt");
        };
        let key = &body[pos..pos + nul_rel];
        pos += nul_rel + 1;

        match elem_type {
            // Double (8 bytes)
            0x01 => {
                let Some(b) = body.get(pos..pos + 8) else {
                    return Err("corrupt");
                };
                pos += 8;
                let v = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                push_kv(out, first, parent, in_array, key, v.to_string().as_bytes())?;
            }
            // UTF-8 String (0x02), JS Code (0x0D), Symbol (0x0E)
            0x02 | 0x0D | 0x0E => {
                let Some(s) = read_bson_string(body, &mut pos) else {
                    return Err("corrupt");
                };
                push_kv(out, first, parent, in_array, key, s)?;
            }
            // Embedded Document (0x03) or Array (0x04)
            0x03 | 0x04 => {
                let sub = document_at(body, pos).ok_or("corrupt")?;
                let name = if in_array {
                    parent.to_string()
                } else if parent.is_empty() {
                    String::from_utf8_lossy(key).into_owned()
                } else {
                    format!("{parent}.{}", String::from_utf8_lossy(key))
                };
                // Every nested document copies the name, so it stays short.
                if name.len() > MAX_NAME_BYTES {
                    return Err("limit_depth");
                }
                parse_doc_body(
                    &sub[4..sub.len() - 1],
                    depth + 1,
                    &name,
                    elem_type == 0x04,
                    first,
                    out,
                )?;
                pos += sub.len();
            }
            // Binary (int32 len + 1 subtype byte + len bytes)
            0x05 => {
                let Some(len_b) = body.get(pos..pos + 4) else {
                    return Err("corrupt");
                };
                let bin_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
                if bin_len < 0 {
                    return Err("corrupt");
                }
                let Some(end) = pos
                    .checked_add(5)
                    .and_then(|p| p.checked_add(bin_len as usize))
                else {
                    return Err("corrupt");
                };
                let Some(data) = body.get(pos + 5..end) else {
                    return Err("corrupt");
                };
                let subtype = body[pos + 4];
                if let Ok(text) = std::str::from_utf8(data) {
                    // UUIDs and hashes are never text.
                    if !matches!(subtype, 0x03..=0x05) {
                        push_kv(out, first, parent, in_array, key, text.as_bytes())?;
                    }
                } else if is_container(Path::new("value"), data) {
                    out.attach(data);
                } else if data.len() > MAX_IDENTIFIER_BYTES {
                    out.omit("binary");
                }
                pos = end;
            }
            // Undefined (0x06)
            0x06 | 0x0A | 0x7F | 0xFF => {}
            // ObjectId (12 bytes)
            0x07 => {
                let Some(end) = pos.checked_add(12) else {
                    return Err("corrupt");
                };
                if end > body.len() {
                    return Err("corrupt");
                }
                pos = end;
            }
            // Boolean (1 byte)
            0x08 => {
                let Some(&b) = body.get(pos) else {
                    return Err("corrupt");
                };
                pos += 1;
                push_kv(
                    out,
                    first,
                    parent,
                    in_array,
                    key,
                    if b != 0 { b"true" } else { b"false" },
                )?;
            }
            // UTC datetime: how a date of birth is usually stored
            0x09 => {
                let Some(b) = body.get(pos..pos + 8) else {
                    return Err("corrupt");
                };
                pos += 8;
                let v = i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                push_kv(out, first, parent, in_array, key, date_of(v).as_bytes())?;
            }
            // Timestamp (8 bytes, internal to MongoDB)
            0x11 => {
                let Some(end) = pos.checked_add(8) else {
                    return Err("corrupt");
                };
                if end > body.len() {
                    return Err("corrupt");
                }
                pos = end;
            }
            // Regex (two cstrings: pattern, options)
            0x0B => {
                for part in 0..2 {
                    let Some(rel) = body[pos..].iter().position(|&b| b == 0) else {
                        return Err("corrupt");
                    };
                    if part == 0 {
                        push_kv(out, first, parent, in_array, key, &body[pos..pos + rel])?;
                    }
                    pos += rel + 1;
                }
            }
            // DBPointer (string + 12 bytes)
            0x0C => {
                if read_bson_string(body, &mut pos).is_none() {
                    return Err("corrupt");
                }
                let Some(end) = pos.checked_add(12) else {
                    return Err("corrupt");
                };
                if end > body.len() {
                    return Err("corrupt");
                }
                pos = end;
            }
            // JS Code with Scope (int32 total_len, string, document)
            0x0F => {
                let Some(len_b) = body.get(pos..pos + 4) else {
                    return Err("corrupt");
                };
                let total_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
                let end = usize::try_from(total_len)
                    .ok()
                    .and_then(|len| pos.checked_add(len))
                    .filter(|&end| end >= pos + 4 && end <= body.len())
                    .ok_or("corrupt")?;
                let mut at = pos + 4;
                let code = read_bson_string(body, &mut at).ok_or("corrupt")?;
                push_kv(out, first, parent, in_array, key, code)?;
                let scope = document_at(body, at).ok_or("corrupt")?;
                parse_doc_body(
                    &scope[4..scope.len() - 1],
                    depth + 1,
                    parent,
                    false,
                    first,
                    out,
                )?;
                pos = end;
            }
            // Int32 (4 bytes)
            0x10 => {
                let Some(b) = body.get(pos..pos + 4) else {
                    return Err("corrupt");
                };
                pos += 4;
                let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                push_kv(out, first, parent, in_array, key, v.to_string().as_bytes())?;
            }
            // Int64 (8 bytes)
            0x12 => {
                let Some(b) = body.get(pos..pos + 8) else {
                    return Err("corrupt");
                };
                pos += 8;
                let v = i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                push_kv(out, first, parent, in_array, key, v.to_string().as_bytes())?;
            }
            // Decimal128 (16 bytes)
            0x13 => {
                let Some(b) = body.get(pos..pos + 16) else {
                    return Err("corrupt");
                };
                pos += 16;
                let mut raw = [0; 16];
                raw.copy_from_slice(b);
                if let Some(value) = decimal_of(u128::from_le_bytes(raw)) {
                    push_kv(out, first, parent, in_array, key, value.as_bytes())?;
                }
            }
            _ => return Err("corrupt"),
        }
    }
    Ok(())
}

fn read_bson_string<'a>(body: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len_b = body.get(*pos..*pos + 4)?;
    let str_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
    if str_len < 1 {
        return None;
    }
    let str_len = str_len as usize;
    let start = pos.checked_add(4)?;
    let end = start.checked_add(str_len)?;
    let slice = body.get(start..end)?;
    if slice[slice.len() - 1] != 0 {
        return None;
    }
    *pos = end;
    Some(&slice[..slice.len() - 1])
}

fn push_kv(
    out: &mut DumpSink<'_>,
    first: &mut bool,
    parent: &str,
    in_array: bool,
    key: &[u8],
    val: &[u8],
) -> Result<(), Reason> {
    if !*first {
        out.push(b", ")?;
    }
    *first = false;
    if in_array {
        out.push(parent.as_bytes())?;
    } else {
        if !parent.is_empty() {
            out.push(parent.as_bytes())?;
            out.push(b".")?;
        }
        out.push(key)?;
    }
    out.push(b"=")?;
    out.push(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bson_doc(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (k, v) in fields {
            body.push(0x02); // UTF-8 string
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            let vlen = (v.len() + 1) as i32;
            body.extend_from_slice(&vlen.to_le_bytes());
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        let total = (4 + body.len() + 1) as i32;
        let mut doc = Vec::with_capacity(total as usize);
        doc.extend_from_slice(&total.to_le_bytes());
        doc.extend_from_slice(&body);
        doc.push(0);
        doc
    }

    #[test]
    fn parses_concatenated_bson_documents() {
        let mut dump = bson_doc(&[
            ("name", "Ivan Petrov"),
            ("email", "ivan.petrov@nordic-corp.io"),
            ("phone", "+491701234567"),
        ]);
        dump.extend_from_slice(&bson_doc(&[("name", "Anna Smirnova")]));

        assert!(is_bson(Path::new("users.bson"), &dump));
        let units = crate::container::expand(Path::new("users.bson"), None, &dump);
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
        let first_line = combined.lines().next().unwrap_or("");
        assert!(first_line.contains("name=Ivan Petrov"));
        assert!(first_line.contains("email=ivan.petrov@nordic-corp.io"));
        assert!(first_line.contains("phone=+491701234567"));
        assert!(combined.contains("name=Anna Smirnova"));
    }

    fn doc_of(body: &[u8]) -> Vec<u8> {
        let mut doc = ((body.len() + 5) as i32).to_le_bytes().to_vec();
        doc.extend_from_slice(body);
        doc.push(0);
        doc
    }

    fn read_back(dump: &[u8]) -> (String, Vec<String>) {
        let mut text = String::new();
        let mut skipped = Vec::new();
        for unit in crate::container::expand(Path::new("users.bson"), None, dump) {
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

    #[test]
    fn keeps_parent_names_and_dates() {
        let mut date = b"\x090\x00".to_vec();
        date.extend_from_slice(&489_715_200_000_i64.to_le_bytes());
        let mut body = b"\x04dob\x00".to_vec();
        body.extend_from_slice(&doc_of(&date));
        body.extend_from_slice(b"\x03passport\x00");
        body.extend_from_slice(&doc_of(b"\x02number\x00\x02\x00\x00\x00X\x00"));

        let (text, skipped) = read_back(&doc_of(&body));
        assert_eq!(text, "dob=1985-07-09, passport.number=X\n");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn reads_past_a_bad_document_and_reports_it() {
        let mut dump = bson_doc(&[("a", "one")]);
        dump.extend_from_slice(&doc_of(b"\x60bad\x00"));
        dump.extend_from_slice(&bson_doc(&[("b", "two")]));
        let (text, skipped) = read_back(&dump);
        assert_eq!(text, "a=one\n\nb=two\n");
        assert_eq!(skipped, ["corrupt"]);
    }

    #[test]
    fn rejects_corrupt_bson_gracefully() {
        let bad = b"\x09\x00\x00\x00\x02abc\x01"; // missing trailing NUL
        assert!(!is_bson(Path::new("bad.bson"), bad));
    }

    #[test]
    fn reads_decimals_regexes_and_compressed_binary_values() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, b"inside=the-attachment").unwrap();
        let gz = gz.finish().unwrap();

        let mut body = b"\x13balance\x00".to_vec();
        let cents: u128 = (6174_u128 << 113) | 12_345;
        body.extend_from_slice(&cents.to_le_bytes());
        body.extend_from_slice(b"\x0Bmatch\x00pattern-text\x00i\x00");
        body.extend_from_slice(b"\x05blob\x00");
        body.extend_from_slice(&(gz.len() as i32).to_le_bytes());
        body.push(0);
        body.extend_from_slice(&gz);

        let (text, skipped) = read_back(&doc_of(&body));
        assert!(
            text.contains("balance=123.45, match=pattern-text"),
            "{text}"
        );
        assert!(text.contains("inside=the-attachment"), "{text}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }
}
