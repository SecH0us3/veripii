//! HTTP Archive (`.har`) JSON analyzer: extracts request URLs, headers,
//! query strings, cookies, POST bodies, and response headers/cookies/text bodies.

use std::fmt::Write;
use std::path::Path;

use serde_json::Value;
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{Reason, Walker, join};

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
        let Some(entries) = root
            .get("log")
            .and_then(|l| l.get("entries"))
            .and_then(Value::as_array)
        else {
            return Ok(());
        };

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
                push_kv_array(resp.get("headers"), ": ", &mut resp_buf);
                push_kv_array(resp.get("cookies"), "=", &mut resp_buf);
                if let Some(content) = resp.get("content")
                    && let Some(text) = content.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    if content.get("encoding").and_then(Value::as_str) == Some("base64") {
                        self.note_skipped(
                            &join(path, &format!("entry-{idx}/response/body")),
                            "binary",
                        );
                    } else {
                        let _ = writeln!(resp_buf, "{text}");
                    }
                }
                self.emit_har_text(path, &format!("entry-{idx}/response"), resp_buf);
            }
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
                "entries": [
                    {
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
            p.ends_with("entry-0/request")
                && c.contains("alice@example.com")
                && c.contains("bob@example.com")
                && c.contains("+14155550100")
        }));
        assert!(texts.iter().any(|(p, c)| {
            p.ends_with("entry-0/response")
                && c.contains("resp@example.com")
                && c.contains("carol@example.com")
        }));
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
    fn har_base64_response_reports_skipped_binary() {
        let har = serde_json::json!({
            "log": {
                "version": "1.2",
                "entries": [{
                    "response": {
                        "content": {
                            "encoding": "base64",
                            "text": "SGVsbG8="
                        }
                    }
                }]
            }
        });
        let raw = serde_json::to_vec(&har).unwrap();
        let units = expand(Path::new("trace.har"), None, &raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { location, reason }
                if reason == "binary"
                    && location.path.to_string_lossy().ends_with("entry-0/response/body")
        )));
    }
}
