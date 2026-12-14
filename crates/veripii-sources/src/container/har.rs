//! HTTP Archive (`.har`) JSON analyzer: extracts request URLs, headers,
//! query strings, cookies, POST bodies, and response headers/cookies/text bodies.

use std::fmt::Write;
use std::io::Read as _;
use std::path::Path;

use serde_json::Value;
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, join};
use crate::binary::{decode_utf16_bytes, detect_utf16};

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Text of a base64 body, which may be gzipped, or why it cannot be read.
fn decode_base64_text(
    input: &str,
    limit: u64,
    unpacked: &mut u64,
) -> Result<Zeroizing<Vec<u8>>, Reason> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3 / 4));
    let mut group = [0u8; 4];
    let mut glen = 0usize;
    let mut pad = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if pad > 0 && b != b'=' {
            return Err("binary");
        }
        if b == b'=' {
            group[glen] = 0;
            glen += 1;
            pad += 1;
        } else {
            group[glen] = b64_val(b).ok_or("binary")?;
            glen += 1;
        }
        if glen == 4 {
            let n = match pad {
                0 => 3,
                1 => 2,
                2 => 1,
                _ => return Err("binary"),
            };
            let v = (u32::from(group[0]) << 18)
                | (u32::from(group[1]) << 12)
                | (u32::from(group[2]) << 6)
                | u32::from(group[3]);
            let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
            for &byte in &bytes[..n] {
                if (out.len() as u64) >= limit {
                    return Err("limit_size");
                }
                out.push(byte);
            }
            glen = 0;
            if pad > 0 {
                break;
            }
        }
    }
    if glen != 0 {
        return Err("binary");
    }
    if out.starts_with(&[0x1F, 0x8B]) {
        // The same compression limit as for a `.gz` file.
        let by_ratio = (out.len() as u64)
            .saturating_mul(MAX_RATIO)
            .max(RATIO_FLOOR_BYTES);
        let allowed = by_ratio.min(limit);
        let mut gunzip = Zeroizing::new(Vec::new());
        let read = flate2::read::MultiGzDecoder::new(out.as_slice())
            .take(allowed.saturating_add(1))
            .read_to_end(&mut gunzip);
        *unpacked = gunzip.len() as u64;
        read.map_err(|_| "corrupt")?;
        if (gunzip.len() as u64) > allowed {
            return Err(if allowed == limit {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        out = gunzip;
    }
    if out.contains(&0) {
        let enc = detect_utf16(&out).ok_or("binary")?;
        let utf8 = Zeroizing::new(decode_utf16_bytes(&out, enc).ok_or("binary")?);
        if utf8.contains(&0) || (utf8.len() as u64) > limit {
            return Err("binary");
        }
        return Ok(utf8);
    }
    Ok(out)
}

fn is_text_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || matches!(
            base.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-javascript"
                | "application/x-www-form-urlencoded"
        )
        || base.ends_with("+json")
        || base.ends_with("+xml")
}

fn push_kv_array(arr: Option<&Value>, sep: &str, out: &mut Zeroizing<String>) {
    let Some(items) = arr.and_then(Value::as_array) else {
        return;
    };
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let value = item.get("value").and_then(Value::as_str).unwrap_or("");
        if !name.is_empty() || !value.is_empty() {
            let _ = writeln!(out, "{name}{sep}{value}");
        }
    }
}

impl Walker {
    fn emit_har_text(&mut self, container: &Path, sub: &str, text: Zeroizing<String>) {
        if text.trim().is_empty() || self.exhausted {
            return;
        }
        if !self.take_entry(container) {
            return;
        }
        if let Err(reason) = self.charge(text.len()) {
            self.skip(container, reason);
            return;
        }
        let address = join(container, sub);
        let location = self.location(&address, false);
        self.units.push(ScanUnit::Text {
            location,
            content: text.as_bytes().to_vec(),
            added_lines: None,
            csv_header: None,
        });
    }

    pub(super) fn har(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let root: Value = serde_json::from_slice(bytes).map_err(|_| "corrupt")?;
        let Some(log) = root.get("log").and_then(Value::as_object) else {
            // Valid JSON with `.har` extension but no HAR `log`: scan as plain text.
            if !bytes.is_empty() && !self.exhausted && self.take_entry(path) {
                self.charge(bytes.len())?;
                self.units.push(ScanUnit::Text {
                    location: self.location(path, false),
                    content: bytes.to_vec(),
                    added_lines: None,
                    csv_header: None,
                });
            }
            return Ok(());
        };

        let mut log_meta = Zeroizing::new(String::new());
        if let Some(comment) = log.get("comment").and_then(Value::as_str)
            && !comment.is_empty()
        {
            let _ = writeln!(log_meta, "comment: {comment}");
        }
        if let Some(pages) = log.get("pages").and_then(Value::as_array) {
            for page in pages {
                for field in ["id", "title", "comment"] {
                    if let Some(val) = page.get(field).and_then(Value::as_str)
                        && !val.is_empty()
                    {
                        let _ = writeln!(log_meta, "{field}: {val}");
                    }
                }
            }
        }
        self.emit_har_text(path, "log/meta", log_meta);

        let Some(entries) = log.get("entries").and_then(Value::as_array) else {
            return Ok(());
        };

        let mut skipped_binary_body = false;

        for (idx, entry) in entries.iter().enumerate() {
            if self.exhausted {
                break;
            }
            if let Some(req) = entry.get("request") {
                let mut req_buf = Zeroizing::new(String::new());
                if let Some(url) = req.get("url").and_then(Value::as_str)
                    && !url.is_empty()
                {
                    let _ = writeln!(req_buf, "url: {url}");
                }
                if let Some(comment) = req.get("comment").and_then(Value::as_str)
                    && !comment.is_empty()
                {
                    let _ = writeln!(req_buf, "comment: {comment}");
                }
                if let Some(comment) = entry.get("comment").and_then(Value::as_str)
                    && !comment.is_empty()
                {
                    let _ = writeln!(req_buf, "entry_comment: {comment}");
                }
                if let Some(ip) = entry.get("serverIPAddress").and_then(Value::as_str)
                    && !ip.is_empty()
                {
                    let _ = writeln!(req_buf, "serverIPAddress: {ip}");
                }
                push_kv_array(req.get("headers"), ": ", &mut req_buf);
                push_kv_array(req.get("queryString"), "=", &mut req_buf);
                push_kv_array(req.get("cookies"), "=", &mut req_buf);
                if let Some(post) = req.get("postData") {
                    if let Some(text) = post.get("text").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        let _ = writeln!(req_buf, "{text}");
                    }
                    push_kv_array(post.get("params"), "=", &mut req_buf);
                }
                self.emit_har_text(path, &format!("entry-{idx}/request"), req_buf);
            }

            if self.exhausted {
                break;
            }
            if let Some(resp) = entry.get("response") {
                let mut resp_buf = Zeroizing::new(String::new());
                if let Some(redir) = resp.get("redirectURL").and_then(Value::as_str)
                    && !redir.is_empty()
                {
                    let _ = writeln!(resp_buf, "redirectURL: {redir}");
                }
                if let Some(comment) = resp.get("comment").and_then(Value::as_str)
                    && !comment.is_empty()
                {
                    let _ = writeln!(resp_buf, "comment: {comment}");
                }
                push_kv_array(resp.get("headers"), ": ", &mut resp_buf);
                push_kv_array(resp.get("cookies"), "=", &mut resp_buf);
                if let Some(content) = resp.get("content")
                    && let Some(text) = content.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    if content.get("encoding").and_then(Value::as_str) == Some("base64") {
                        let mime = content
                            .get("mimeType")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let mut unpacked = 0;
                        let decoded = if is_text_mime(mime) {
                            decode_base64_text(text, self.bytes_left, &mut unpacked)
                        } else {
                            Err("binary")
                        };
                        // Unpacked bytes count even when nothing of them is scanned;
                        // a body that is kept is charged with its entry.
                        let kept = decoded
                            .as_ref()
                            .is_ok_and(|body| !body.iter().all(u8::is_ascii_whitespace));
                        if !kept {
                            self.bytes_left = self.bytes_left.saturating_sub(unpacked);
                        }
                        match decoded {
                            Ok(decoded) => {
                                let _ = writeln!(resp_buf, "{}", String::from_utf8_lossy(&decoded));
                            }
                            Err("binary") => skipped_binary_body = true,
                            Err(reason) => self.note_skipped(
                                &join(path, &format!("entry-{idx}/response")),
                                reason,
                            ),
                        }
                    } else {
                        let _ = writeln!(resp_buf, "{text}");
                    }
                }
                self.emit_har_text(path, &format!("entry-{idx}/response"), resp_buf);
            } else {
                let mut meta_buf = Zeroizing::new(String::new());
                if let Some(comment) = entry.get("comment").and_then(Value::as_str)
                    && !comment.is_empty()
                {
                    let _ = writeln!(meta_buf, "entry_comment: {comment}");
                }
                if let Some(ip) = entry.get("serverIPAddress").and_then(Value::as_str)
                    && !ip.is_empty()
                {
                    let _ = writeln!(meta_buf, "serverIPAddress: {ip}");
                }
                self.emit_har_text(path, &format!("entry-{idx}/meta"), meta_buf);
            }
        }

        if skipped_binary_body {
            self.note_skipped(path, "binary");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use veripii_core::ScanUnit;

    use crate::container::expand;

    #[test]
    fn har_extracts_request_and_response_data() {
        let har = serde_json::json!({
            "log": {
                "version": "1.2",
                "comment": "trace_owner=logcomment@example.com",
                "pages": [{"id": "page_1", "title": "Profile of page@example.com"}],
                "entries": [
                    {
                        "comment": "entrycomment@example.com",
                        "serverIPAddress": "198.51.100.42",
                        "request": {
                            "url": "https://api.example.com/users?email=alice@example.com",
                            "headers": [{"name": "X-User", "value": "bob@example.com"}],
                            "queryString": [{"name": "email", "value": "alice@example.com"}],
                            "cookies": [{"name": "session_email", "value": "cookie@example.com"}],
                            "postData": {
                                "text": "{\"phone\":\"+14155550100\"}"
                            }
                        },
                        "response": {
                            "redirectURL": "https://api.example.com/next?user=redir@example.com",
                            "headers": [{"name": "Set-Cookie", "value": "user=resp@example.com"}],
                            "content": {
                                "mimeType": "application/json",
                                "text": "{\"contact\":\"carol@example.com\"}"
                            }
                        }
                    }
                ]
            }
        });
        let raw = serde_json::to_vec(&har).unwrap();
        let units = expand(Path::new("trace.har"), None, &raw);
        let texts: Vec<(String, String)> = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text {
                    location, content, ..
                } => Some((
                    location.path.to_string_lossy().into_owned(),
                    String::from_utf8_lossy(content).into_owned(),
                )),
                _ => None,
            })
            .collect();

        assert!(texts.iter().any(|(p, c)| {
            p.ends_with("log/meta")
                && c.contains("logcomment@example.com")
                && c.contains("page@example.com")
        }));
        assert!(texts.iter().any(|(p, c)| {
            p.ends_with("entry-0/request")
                && c.contains("alice@example.com")
                && c.contains("bob@example.com")
                && c.contains("entrycomment@example.com")
                && c.contains("198.51.100.42")
                && c.contains("+14155550100")
        }));
        assert!(texts.iter().any(|(p, c)| {
            p.ends_with("entry-0/response")
                && c.contains("redir@example.com")
                && c.contains("resp@example.com")
                && c.contains("carol@example.com")
        }));
    }

    #[test]
    fn non_har_json_falls_back_to_plain_text() {
        let raw = br#"{"email":"fallback@example.com"}"#;
        let units = expand(Path::new("weird.har"), None, raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { content, .. }
                if String::from_utf8_lossy(content).contains("fallback@example.com")
        )));
    }

    #[test]
    fn corrupt_har_reports_skipped() {
        let units = expand(Path::new("broken.har"), None, b"{bad json");
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
        )));
    }

    #[test]
    fn har_decodes_base64_text_mime_and_emits_single_skip_for_binary_bodies() {
        // `eyJlbWFpbCI6ImNhcm9sQGV4YW1wbGUuY29tIn0=` -> `{"email":"carol@example.com"}`
        let har = serde_json::json!({
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "response": {
                            "content": {
                                "mimeType": "application/json; charset=utf-8",
                                "encoding": "base64",
                                "text": "eyJlbWFpbCI6ImNhcm9sQGV4YW1wbGUuY29tIn0="
                            }
                        }
                    },
                    {
                        "response": {
                            "content": {
                                "mimeType": "image/png",
                                "encoding": "base64",
                                "text": "iVBORw0KGgo="
                            }
                        }
                    },
                    {
                        "response": {
                            "content": {
                                "mimeType": "font/woff2",
                                "encoding": "base64",
                                "text": "d09GMg=="
                            }
                        }
                    }
                ]
            }
        });
        let raw = serde_json::to_vec(&har).unwrap();
        let units = expand(Path::new("trace.har"), None, &raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path.to_string_lossy().ends_with("entry-0/response")
                    && String::from_utf8_lossy(content).contains("carol@example.com")
        )));
        let skips: Vec<_> = units
            .iter()
            .filter(|u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "binary"))
            .collect();
        assert_eq!(skips.len(), 1);
    }

    #[test]
    fn har_decodes_base64_utf16_text_mime() {
        use base64::Engine as _;

        let mut utf16 = vec![0xFFu8, 0xFE];
        for unit in "utf16@example.com".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
        let har = serde_json::json!({
            "log": {
                "version": "1.2",
                "entries": [{
                    "response": {
                        "content": {
                            "mimeType": "text/plain; charset=utf-16le",
                            "encoding": "base64",
                            "text": encoded
                        }
                    }
                }]
            }
        });
        let raw = serde_json::to_vec(&har).unwrap();
        let units = expand(Path::new("utf16.har"), None, &raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path.to_string_lossy().ends_with("entry-0/response")
                    && String::from_utf8_lossy(content).contains("utf16@example.com")
        )));
        assert!(!units.iter().any(|u| matches!(u, ScanUnit::Skipped { .. })));
    }
}
