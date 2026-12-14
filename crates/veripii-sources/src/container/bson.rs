//! Pure-Rust, zero-dependency MongoDB BSON (`.bson`, `mongodump`) reader.
//!
//! Parses a sequence of concatenated BSON documents in memory and emits one
//! `key=value` line per document so multi-field PII (name + email + phone)
//! triggers composite rules with field-name context preserved.

use std::path::Path;

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, Walker, join};

/// Maximum nesting depth for embedded BSON documents and arrays.
const MAX_BSON_DEPTH: usize = 64;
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

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    let mut pos = 0usize;
    let mut lines = Zeroizing::new(Vec::<u8>::new());
    let mut chunk_idx = 0usize;
    let mut docs_read = 0usize;
    let mut had_corrupt = false;

    while pos < bytes.len() && docs_read < MAX_BSON_DOCS {
        let Some(len_bytes) = bytes.get(pos..pos + 4) else {
            had_corrupt = true;
            break;
        };
        let doc_len = i32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
        if doc_len < 5 {
            had_corrupt = true;
            break;
        }
        let doc_len = doc_len as usize;
        let Some(doc_end) = pos.checked_add(doc_len) else {
            had_corrupt = true;
            break;
        };
        let Some(doc) = bytes.get(pos..doc_end) else {
            had_corrupt = true;
            break;
        };
        if doc[doc.len() - 1] != 0 {
            had_corrupt = true;
            break;
        }

        let line_start = lines.len();
        if !parse_doc_body(&doc[4..doc.len() - 1], 0, &mut lines) {
            had_corrupt = true;
            lines.truncate(line_start);
            break;
        }
        if lines.len() > line_start {
            lines.push(b'\n');
        }

        pos = doc_end;
        docs_read += 1;

        if lines.len() >= CHUNK_BYTES && !flush_chunk(walker, path, &mut lines, &mut chunk_idx) {
            return;
        }
    }

    if !lines.is_empty() {
        let _ = flush_chunk(walker, path, &mut lines, &mut chunk_idx);
    }
    if had_corrupt && docs_read == 0 {
        walker.skip(path, "corrupt");
    }
}

fn flush_chunk(
    walker: &mut Walker,
    path: &Path,
    lines: &mut Zeroizing<Vec<u8>>,
    chunk_idx: &mut usize,
) -> bool {
    if lines.is_empty() {
        return true;
    }
    if let Err(reason) = walker.charge(lines.len()) {
        walker.skip(path, reason);
        lines.clear();
        return false;
    }
    let name = if *chunk_idx == 0 {
        "documents".to_string()
    } else {
        format!("documents-{}", *chunk_idx + 1)
    };
    *chunk_idx += 1;
    let addr = join(path, &name);
    let text = String::from_utf8_lossy(lines).into_owned();
    lines.clear();
    walker.rows(addr, text, None, 1);
    true
}

fn parse_doc_body(body: &[u8], depth: usize, out: &mut Vec<u8>) -> bool {
    if depth > MAX_BSON_DEPTH {
        return false;
    }
    let mut pos = 0usize;
    let mut first = true;
    while pos < body.len() {
        let elem_type = body[pos];
        pos += 1;
        let Some(nul_rel) = body[pos..].iter().position(|&b| b == 0) else {
            return false;
        };
        let key = &body[pos..pos + nul_rel];
        pos += nul_rel + 1;

        match elem_type {
            // Double (8 bytes)
            0x01 => {
                let Some(b) = body.get(pos..pos + 8) else {
                    return false;
                };
                pos += 8;
                let v = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                push_kv(out, &mut first, key, v.to_string().as_bytes());
            }
            // UTF-8 String (0x02), JS Code (0x0D), Symbol (0x0E)
            0x02 | 0x0D | 0x0E => {
                let Some(s) = read_bson_string(body, &mut pos) else {
                    return false;
                };
                push_kv(out, &mut first, key, s);
            }
            // Embedded Document (0x03) or Array (0x04)
            0x03 | 0x04 => {
                let Some(len_b) = body.get(pos..pos + 4) else {
                    return false;
                };
                let sub_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
                if sub_len < 5 {
                    return false;
                }
                let sub_len = sub_len as usize;
                let Some(sub_end) = pos.checked_add(sub_len) else {
                    return false;
                };
                let Some(sub) = body.get(pos..sub_end) else {
                    return false;
                };
                if sub[sub.len() - 1] != 0 {
                    return false;
                }
                if !first {
                    out.push(b' ');
                }
                first = false;
                if !parse_doc_body(&sub[4..sub.len() - 1], depth + 1, out) {
                    return false;
                }
                pos = sub_end;
            }
            // Binary (int32 len + 1 subtype byte + len bytes)
            0x05 => {
                let Some(len_b) = body.get(pos..pos + 4) else {
                    return false;
                };
                let bin_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
                if bin_len < 0 {
                    return false;
                }
                let Some(end) = pos
                    .checked_add(5)
                    .and_then(|p| p.checked_add(bin_len as usize))
                else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            // Undefined (0x06), Null (0x0A), MinKey (0xFF), MaxKey (0x7F)
            0x06 | 0x0A | 0x7F | 0xFF => {}
            // ObjectId (12 bytes)
            0x07 => {
                let Some(end) = pos.checked_add(12) else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            // Boolean (1 byte)
            0x08 => {
                let Some(&b) = body.get(pos) else {
                    return false;
                };
                pos += 1;
                push_kv(
                    out,
                    &mut first,
                    key,
                    if b != 0 { b"true" } else { b"false" },
                );
            }
            // UTC DateTime (8 bytes) / Timestamp (8 bytes)
            0x09 | 0x11 => {
                let Some(end) = pos.checked_add(8) else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            // Regex (two cstrings)
            0x0B => {
                for _ in 0..2 {
                    let Some(rel) = body[pos..].iter().position(|&b| b == 0) else {
                        return false;
                    };
                    pos += rel + 1;
                }
            }
            // DBPointer (string + 12 bytes)
            0x0C => {
                if read_bson_string(body, &mut pos).is_none() {
                    return false;
                }
                let Some(end) = pos.checked_add(12) else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            // JS Code with Scope (int32 total_len)
            0x0F => {
                let Some(len_b) = body.get(pos..pos + 4) else {
                    return false;
                };
                let total_len = i32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
                if total_len < 5 {
                    return false;
                }
                let Some(end) = pos.checked_add(total_len as usize) else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            // Int32 (4 bytes)
            0x10 => {
                let Some(b) = body.get(pos..pos + 4) else {
                    return false;
                };
                pos += 4;
                let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                push_kv(out, &mut first, key, v.to_string().as_bytes());
            }
            // Int64 (8 bytes)
            0x12 => {
                let Some(b) = body.get(pos..pos + 8) else {
                    return false;
                };
                pos += 8;
                let v = i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                push_kv(out, &mut first, key, v.to_string().as_bytes());
            }
            // Decimal128 (16 bytes)
            0x13 => {
                let Some(end) = pos.checked_add(16) else {
                    return false;
                };
                if end > body.len() {
                    return false;
                }
                pos = end;
            }
            _ => return false,
        }
    }
    true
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

fn push_kv(out: &mut Vec<u8>, first: &mut bool, key: &[u8], val: &[u8]) {
    if !*first {
        out.push(b' ');
    }
    *first = false;
    append_sanitized(out, key);
    out.push(b'=');
    append_sanitized(out, val);
}

fn append_sanitized(out: &mut Vec<u8>, raw: &[u8]) {
    for &b in raw {
        if b == b'\n' || b == b'\r' || b == 0 {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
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

    #[test]
    fn rejects_corrupt_bson_gracefully() {
        let bad = b"\x09\x00\x00\x00\x02abc\x01"; // missing trailing NUL
        assert!(!is_bson(Path::new("bad.bson"), bad));
    }
}
