//! Jupyter Notebook (`.ipynb`) JSON analyzer: extracts cell source code and
//! outputs (`stream`, `text/plain`, `text/html`, `text/csv`, `application/json`,
//! and error tracebacks).

use std::path::Path;

use serde_json::Value;
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{Reason, Walker, join};

fn json_text(val: &Value) -> Zeroizing<String> {
    match val {
        Value::String(s) => Zeroizing::new(s.clone()),
        Value::Array(items) => {
            let mut out = Zeroizing::new(String::new());
            for item in items {
                if let Some(s) = item.as_str() {
                    out.push_str(s);
                }
            }
            out
        }
        _ => Zeroizing::new(String::new()),
    }
}

fn strip_html_to_text(html: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(html.len()));
    let mut in_tag = false;
    let mut tag = String::new();
    for ch in html.chars() {
        if in_tag {
            if ch == '>' {
                in_tag = false;
                let lower = tag.trim().to_ascii_lowercase();
                let name = lower.split_whitespace().next().unwrap_or("");
                if matches!(
                    name,
                    "/tr"
                        | "/p"
                        | "br"
                        | "br/"
                        | "/div"
                        | "/li"
                        | "/h1"
                        | "/h2"
                        | "/h3"
                        | "/h4"
                        | "/h5"
                        | "/h6"
                ) {
                    out.push('\n');
                } else if matches!(name, "/td" | "/th") {
                    out.push('\t');
                }
                tag.clear();
            } else if tag.len() < 32 {
                tag.push(ch);
            }
        } else if ch == '<' {
            in_tag = true;
            tag.clear();
        } else {
            out.push(ch);
        }
    }
    out
}

impl Walker {
    fn emit_notebook_text(&mut self, container: &Path, sub: &str, text: Zeroizing<String>) {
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
        let content = text.as_bytes().to_vec();
        self.units.push(ScanUnit::Text {
            location,
            content,
            added_lines: None,
            csv_header: None,
        });
    }

    pub(super) fn notebook(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let root: Value = serde_json::from_slice(bytes).map_err(|_| "corrupt")?;
        if let Some(meta) = root.get("metadata").and_then(Value::as_object)
            && !meta.is_empty()
            && let Ok(serialized) = serde_json::to_string_pretty(meta)
        {
            self.emit_notebook_text(path, "metadata", Zeroizing::new(serialized));
        }
        let Some(cells) = root.get("cells").and_then(Value::as_array) else {
            if root.get("metadata").is_none()
                && !bytes.is_empty()
                && !self.exhausted
                && self.take_entry(path)
            {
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

        for (idx, cell) in cells.iter().enumerate() {
            if self.exhausted {
                break;
            }
            if let Some(src) = cell.get("source") {
                let text = json_text(src);
                self.emit_notebook_text(path, &format!("cell-{idx}/source"), text);
            }

            let Some(outputs) = cell.get("outputs").and_then(Value::as_array) else {
                continue;
            };
            for (out_idx, out) in outputs.iter().enumerate() {
                if self.exhausted {
                    break;
                }
                if let Some(stream_text) = out.get("text") {
                    let text = json_text(stream_text);
                    self.emit_notebook_text(path, &format!("cell-{idx}/output-{out_idx}"), text);
                }

                if let Some(data) = out.get("data").and_then(Value::as_object) {
                    if let Some(csv_val) = data.get("text/csv") {
                        let csv = json_text(csv_val);
                        if !csv.trim().is_empty() && !self.exhausted && self.take_entry(path) {
                            match self.charge(csv.len()) {
                                Ok(()) => {
                                    let header = csv
                                        .lines()
                                        .next()
                                        .map(|l| l.trim_end_matches('\r').to_string());
                                    self.rows(
                                        join(path, &format!("cell-{idx}/output-{out_idx}/csv")),
                                        csv.to_string(),
                                        header.as_deref(),
                                        1,
                                    );
                                }
                                Err(reason) => self.skip(path, reason),
                            }
                        }
                    }
                    if let Some(plain) = data.get("text/plain") {
                        let text = json_text(plain);
                        self.emit_notebook_text(
                            path,
                            &format!("cell-{idx}/output-{out_idx}/plain"),
                            text,
                        );
                    }
                    if let Some(html) = data.get("text/html") {
                        let raw_html = json_text(html);
                        let stripped = strip_html_to_text(&raw_html);
                        self.emit_notebook_text(
                            path,
                            &format!("cell-{idx}/output-{out_idx}/html"),
                            stripped,
                        );
                    }
                    if let Some(json_val) = data.get("application/json") {
                        let serialized = match json_val {
                            Value::String(s) => Zeroizing::new(s.clone()),
                            Value::Object(_) | Value::Array(_) => {
                                Zeroizing::new(serde_json::to_string(json_val).unwrap_or_default())
                            }
                            _ => Zeroizing::new(String::new()),
                        };
                        self.emit_notebook_text(
                            path,
                            &format!("cell-{idx}/output-{out_idx}/json"),
                            serialized,
                        );
                    }
                }

                let mut err_buf = Zeroizing::new(String::new());
                if let Some(evalue) = out.get("evalue").and_then(Value::as_str) {
                    err_buf.push_str(evalue);
                    err_buf.push('\n');
                }
                if let Some(tb) = out.get("traceback") {
                    let tb_text = json_text(tb);
                    err_buf.push_str(&tb_text);
                }
                self.emit_notebook_text(
                    path,
                    &format!("cell-{idx}/output-{out_idx}/error"),
                    err_buf,
                );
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
    fn notebook_extracts_source_stream_plain_html_and_csv() {
        let ipynb = serde_json::json!({
            "nbformat": 4,
            "cells": [
                {
                    "cell_type": "code",
                    "source": ["email = \"alice@example.com\"\n", "print(email)"],
                    "outputs": [
                        {
                            "output_type": "stream",
                            "text": ["alice@example.com\n"]
                        },
                        {
                            "output_type": "execute_result",
                            "data": {
                                "text/plain": ["'plain_value'"],
                                "text/html": ["<table><tr><th>email</th><th>phone</th></tr><tr><td>bob@example.com</td><td>+14155550100</td></tr></table>"],
                                "text/csv": ["email,phone\n", "carol@example.com,+14155550101\n"]
                            }
                        }
                    ]
                }
            ]
        });
        let raw = serde_json::to_vec(&ipynb).unwrap();
        let units = expand(Path::new("analysis.ipynb"), None, &raw);
        let texts: Vec<(String, String, Option<String>)> = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text {
                    location,
                    content,
                    csv_header,
                    ..
                } => Some((
                    location.path.to_string_lossy().into_owned(),
                    String::from_utf8_lossy(content).into_owned(),
                    csv_header
                        .as_ref()
                        .map(|h| String::from_utf8_lossy(h).into_owned()),
                )),
                _ => None,
            })
            .collect();

        assert!(
            texts
                .iter()
                .any(|(p, c, _)| p.ends_with("cell-0/source") && c.contains("alice@example.com"))
        );
        assert!(
            texts
                .iter()
                .any(|(p, c, _)| p.ends_with("cell-0/output-0") && c.contains("alice@example.com"))
        );
        assert!(
            texts
                .iter()
                .any(|(p, c, _)| p.ends_with("cell-0/output-1/plain") && c.contains("plain_value"))
        );
        assert!(
            texts
                .iter()
                .any(|(p, c, _)| p.ends_with("cell-0/output-1/html")
                    && c.contains("bob@example.com\t+14155550100"))
        );
        assert!(texts.iter().any(|(p, c, h)| {
            p.ends_with("cell-0/output-1/csv")
                && c.contains("carol@example.com")
                && h.as_deref() == Some("email,phone")
        }));
    }

    #[test]
    fn corrupt_notebook_reports_skipped() {
        let units = expand(Path::new("broken.ipynb"), None, b"{not valid json");
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
        )));
    }

    #[test]
    fn notebook_extracts_top_level_metadata_authors() {
        let ipynb = serde_json::json!({
            "nbformat": 4,
            "metadata": {
                "authors": [{"name": "Author", "email": "frank@example.com"}]
            },
            "cells": []
        });
        let raw = serde_json::to_vec(&ipynb).unwrap();
        let units = expand(Path::new("meta.ipynb"), None, &raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { location, content, .. }
                if location.path.to_string_lossy().ends_with("metadata")
                    && String::from_utf8_lossy(content).contains("frank@example.com")
        )));
    }
}
