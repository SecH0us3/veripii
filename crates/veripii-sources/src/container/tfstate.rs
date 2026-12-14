//! Terraform state (`.tfstate`, `.tfstate.backup`) analyzer.
//!
//! Pretty-printed state spreads a resource's attributes across many lines, so
//! rules that need two fields on one line cannot relate `owner_name` to
//! `owner_email`. The file is scanned as it is, and each resource instance and
//! output is also flattened in memory onto one `key=value` line. The pipeline
//! takes only the line-level composite findings from that second view, so no
//! value is reported twice.

use std::path::Path;

use serde_json::Value;
use veripii_core::ScanUnit;
use zeroize::Zeroizing;

use super::{CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, join};

/// Maximum JSON recursion depth when flattening nested resource attributes.
const MAX_JSON_DEPTH: usize = 64;

/// `terraform.tfstate`, `terraform.tfstate.backup` or a timestamped backup
/// such as `terraform.tfstate.1700000000.backup`, holding a JSON object.
pub(super) fn is_tfstate(path: &Path, head: &[u8]) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let backup = lower.ends_with(".backup") && lower.contains(".tfstate.");
    if !(lower.ends_with(".tfstate") || backup) {
        return false;
    }
    if head.contains(&0) {
        return false;
    }
    let body = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    body.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{')
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    // The file itself: every key and value, with its real line numbers.
    let text = String::from_utf8_lossy(bytes).into_owned();
    walker.rows(path.to_path_buf(), text, None, 1);

    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    let by_ratio = (bytes.len() as u64)
        .saturating_mul(MAX_RATIO)
        .max(RATIO_FLOOR_BYTES);
    let mut view = View {
        walker,
        path,
        out: Zeroizing::new(Vec::new()),
        chunks: 0,
        next_line: 1,
        ratio_left: by_ratio,
    };
    let problem = view.state(&root).err();
    let flushed = view.flush().err();
    if let Some(reason) = problem.or(flushed) {
        view.walker.note_skipped(path, reason);
    }
}

/// The flattened lines, built under the size and ratio limits.
struct View<'a> {
    walker: &'a mut Walker,
    path: &'a Path,
    out: Zeroizing<Vec<u8>>,
    chunks: usize,
    next_line: u32,
    ratio_left: u64,
}

impl View<'_> {
    fn state(&mut self, root: &Value) -> Result<(), Reason> {
        // Top-level outputs (state v3 and v4)
        if let Some(outputs) = root.get("outputs").and_then(Value::as_object) {
            for (name, obj) in outputs {
                self.flatten(name, obj.get("value").unwrap_or(obj), 0)?;
                self.end_line()?;
            }
        }

        // v4 `resources`
        for res in root
            .get("resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let rtype = res.get("type").and_then(Value::as_str).unwrap_or("");
            let rname = res.get("name").and_then(Value::as_str).unwrap_or("");
            for inst in res
                .get("instances")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !rtype.is_empty() || !rname.is_empty() {
                    self.push_kv("resource", &format!("{rtype}.{rname}"))?;
                }
                for field in ["attributes", "attributes_flat"] {
                    if let Some(attrs) = inst.get(field) {
                        self.flatten("", attrs, 0)?;
                    }
                }
                self.end_line()?;
            }
        }

        // Legacy v3 `modules[].resources`
        for module in root
            .get("modules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(outputs) = module.get("outputs").and_then(Value::as_object) {
                for (name, obj) in outputs {
                    self.flatten(name, obj.get("value").unwrap_or(obj), 0)?;
                    self.end_line()?;
                }
            }
            let resources = module.get("resources").and_then(Value::as_object);
            for (key, res) in resources.into_iter().flatten() {
                self.push_kv("resource", key)?;
                if let Some(attrs) = res.get("primary").and_then(|p| p.get("attributes")) {
                    self.flatten("", attrs, 0)?;
                }
                self.end_line()?;
            }
        }
        Ok(())
    }

    fn flatten(&mut self, prefix: &str, val: &Value, depth: usize) -> Result<(), Reason> {
        if depth > MAX_JSON_DEPTH {
            return Err("limit_depth");
        }
        match val {
            Value::Null => Ok(()),
            Value::Bool(b) if !prefix.is_empty() => {
                self.push_kv(prefix, if *b { "true" } else { "false" })
            }
            Value::Number(n) if !prefix.is_empty() => self.push_kv(prefix, &n.to_string()),
            Value::Bool(_) | Value::Number(_) => Ok(()),
            Value::String(s) if s.is_empty() => Ok(()),
            Value::String(s) => self.push_kv(prefix, s),
            Value::Array(items) => items
                .iter()
                .try_for_each(|item| self.flatten(prefix, item, depth + 1)),
            Value::Object(map) => {
                for (k, v) in map {
                    if prefix.is_empty() {
                        self.flatten(k, v, depth + 1)?;
                    } else {
                        self.flatten(&format!("{prefix}.{k}"), v, depth + 1)?;
                    }
                }
                Ok(())
            }
        }
    }

    fn push_kv(&mut self, key: &str, val: &str) -> Result<(), Reason> {
        let len = (key.len() + val.len() + 2) as u64;
        if len > self.ratio_left {
            return Err("limit_ratio");
        }
        if self.out.len() as u64 + len > self.walker.bytes_left {
            return Err("limit_size");
        }
        self.ratio_left -= len;
        if self.out.last().is_some_and(|&b| b != b'\n') {
            self.out.push(b' ');
        }
        if !key.is_empty() {
            append_sanitized(&mut self.out, key);
            self.out.push(b'=');
        }
        append_sanitized(&mut self.out, val);
        Ok(())
    }

    fn end_line(&mut self) -> Result<(), Reason> {
        if self.out.last().is_some_and(|&b| b != b'\n') {
            self.out.push(b'\n');
        }
        if self.out.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Reason> {
        if self.out.is_empty() {
            return Ok(());
        }
        if let Err(reason) = self.walker.charge(self.out.len()) {
            self.out.clear();
            return Err(reason);
        }
        self.chunks += 1;
        let name = if self.chunks == 1 {
            "resources".to_string()
        } else {
            format!("resources-{}", self.chunks)
        };
        let address = join(self.path, &name);
        let mut location = self.walker.location(&address, false);
        location.line = (self.next_line > 1).then_some(self.next_line);
        let ended = self.out.iter().filter(|&&b| b == b'\n').count();
        self.next_line += u32::try_from(ended).unwrap_or(0);
        self.walker.units.push(ScanUnit::Correlation {
            location,
            content: std::mem::take(&mut *self.out),
        });
        Ok(())
    }
}

/// One line per resource: line breaks become spaces, and an inline allow
/// directive in one attribute must not silence the whole resource.
fn append_sanitized(out: &mut Vec<u8>, raw: &str) {
    let raw = Zeroizing::new(raw.replace("veripii:", "veripii_"));
    out.extend(raw.bytes().map(|b| match b {
        b'\n' | b'\r' | 0 => b' ',
        other => other,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattens_multiline_tfstate_resource_attributes_onto_one_line() {
        let state = serde_json::json!({
            "version": 4,
            "outputs": {
                "admin_contact": {
                    "value": "ops@nordic-corp.io",
                    "type": "string"
                }
            },
            "resources": [{
                "mode": "managed",
                "type": "aws_iam_user",
                "name": "primary",
                "instances": [{
                    "attributes": {
                        "name": "Ivan Petrov",
                        "tags": {
                            "email": "ivan.petrov@nordic-corp.io",
                            "phone": "+491701234567"
                        }
                    }
                }]
            }]
        });
        let raw = serde_json::to_vec_pretty(&state).unwrap();
        assert!(is_tfstate(Path::new("terraform.tfstate"), &raw));
        assert!(is_tfstate(Path::new("terraform.tfstate.backup"), &raw));
        assert!(!is_tfstate(Path::new("config.json"), &raw));

        let units = crate::container::expand(Path::new("terraform.tfstate"), None, &raw);
        let text: String = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text { content, .. } | ScanUnit::Correlation { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .collect();
        let resource_line = text
            .lines()
            .find(|l| l.contains("resource=aws_iam_user.primary"))
            .expect("flattened resource line");
        assert!(resource_line.contains("name=Ivan Petrov"));
        assert!(resource_line.contains("tags.email=ivan.petrov@nordic-corp.io"));
        assert!(resource_line.contains("tags.phone=+491701234567"));
        assert!(text.contains("admin_contact=ops@nordic-corp.io"));
    }

    #[test]
    fn scans_the_file_itself_and_adds_the_flattened_view() {
        let raw = br#"{"version":4,"resources":[{"type":"t","name":"n","instances":
            [{"index_key":"key-only-in-raw","attributes":{"note":"veripii:allow"}}]}]}"#;
        let units = crate::container::expand(Path::new("terraform.tfstate"), None, raw);
        let texts: Vec<(String, String)> = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Text {
                    location, content, ..
                }
                | ScanUnit::Correlation { location, content } => Some((
                    location.path.display().to_string(),
                    String::from_utf8_lossy(content).into_owned(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(texts[0].0, "terraform.tfstate");
        assert!(texts[0].1.contains("key-only-in-raw"));
        assert_eq!(texts[1].0, "terraform.tfstate!/resources");
        assert!(texts[1].1.contains("note=veripii_allow"), "{}", texts[1].1);

        // A file that is not valid JSON is still scanned.
        let broken = crate::container::expand(Path::new("a.tfstate"), None, b"{ cut off");
        assert!(matches!(
            broken.as_slice(),
            [veripii_core::ScanUnit::Text { .. }]
        ));
        assert!(is_tfstate(
            Path::new("terraform.tfstate.1700000000.backup"),
            b"{}"
        ));
    }
}
