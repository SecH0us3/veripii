//! Terraform state (`.tfstate`, `.tfstate.backup`) analyzer.
//!
//! Pretty-printed Terraform state files spread a resource's attributes across
//! dozens of lines, preventing single-line composite rules from correlating
//! sibling fields (e.g. `owner_name`, `owner_email`, `phone`). This reader
//! flattens each resource instance's attributes and outputs into compact
//! `key=value` lines in memory without writing anything to disk.

use std::path::Path;

use serde_json::Value;
use zeroize::Zeroizing;

use super::{CHUNK_BYTES, Walker, join};

/// Maximum JSON recursion depth when flattening nested resource attributes.
const MAX_JSON_DEPTH: usize = 64;

/// Returns `true` when `path` is a Terraform state file (`.tfstate` or
/// `.tfstate.backup`) and `head` starts with a UTF-8 JSON object (`{`).
pub(super) fn is_tfstate(path: &Path, head: &[u8]) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".tfstate") || lower.ends_with(".tfstate.backup")) {
        return false;
    }
    if head.contains(&0) {
        return false;
    }
    let body = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    body.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{')
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        walker.skip(path, "corrupt");
        return;
    };

    let mut out = Zeroizing::new(Vec::<u8>::new());
    let mut chunk_idx = 0usize;

    // 1. Top-level outputs (Terraform state v3/v4)
    if let Some(outputs) = root.get("outputs").and_then(Value::as_object) {
        for (name, obj) in outputs {
            let line_start = out.len();
            let mut first = true;
            if let Some(val) = obj.get("value") {
                flatten_value(name, val, 0, &mut first, &mut out);
            } else {
                flatten_value(name, obj, 0, &mut first, &mut out);
            }
            if out.len() > line_start {
                out.push(b'\n');
            }
            if out.len() >= CHUNK_BYTES && !flush_chunk(walker, path, &mut out, &mut chunk_idx) {
                return;
            }
        }
    }

    // 2. Terraform v4 `resources` array
    if let Some(resources) = root.get("resources").and_then(Value::as_array) {
        for res in resources {
            let rtype = res.get("type").and_then(Value::as_str).unwrap_or("");
            let rname = res.get("name").and_then(Value::as_str).unwrap_or("");
            if let Some(instances) = res.get("instances").and_then(Value::as_array) {
                for inst in instances {
                    let line_start = out.len();
                    let mut first = true;
                    if !rtype.is_empty() || !rname.is_empty() {
                        push_kv(
                            &mut out,
                            &mut first,
                            "resource",
                            &format!("{rtype}.{rname}"),
                        );
                    }
                    if let Some(attrs) = inst.get("attributes") {
                        flatten_value("", attrs, 0, &mut first, &mut out);
                    }
                    if let Some(attrs_flat) = inst.get("attributes_flat") {
                        flatten_value("", attrs_flat, 0, &mut first, &mut out);
                    }
                    if out.len() > line_start {
                        out.push(b'\n');
                    }
                    if out.len() >= CHUNK_BYTES
                        && !flush_chunk(walker, path, &mut out, &mut chunk_idx)
                    {
                        return;
                    }
                }
            }
        }
    }

    // 3. Legacy Terraform v3 `modules[].resources` map
    if let Some(modules) = root.get("modules").and_then(Value::as_array) {
        for module in modules {
            if let Some(resources) = module.get("resources").and_then(Value::as_object) {
                for (rkey, res) in resources {
                    let line_start = out.len();
                    let mut first = true;
                    push_kv(&mut out, &mut first, "resource", rkey);
                    if let Some(attrs) = res.get("primary").and_then(|p| p.get("attributes")) {
                        flatten_value("", attrs, 0, &mut first, &mut out);
                    }
                    if out.len() > line_start {
                        out.push(b'\n');
                    }
                    if out.len() >= CHUNK_BYTES
                        && !flush_chunk(walker, path, &mut out, &mut chunk_idx)
                    {
                        return;
                    }
                }
            }
        }
    }

    if !out.is_empty() {
        let _ = flush_chunk(walker, path, &mut out, &mut chunk_idx);
    }
}

fn flush_chunk(
    walker: &mut Walker,
    path: &Path,
    out: &mut Zeroizing<Vec<u8>>,
    chunk_idx: &mut usize,
) -> bool {
    if out.is_empty() {
        return true;
    }
    if let Err(reason) = walker.charge(out.len()) {
        walker.skip(path, reason);
        out.clear();
        return false;
    }
    let name = if *chunk_idx == 0 {
        "resources".to_string()
    } else {
        format!("resources-{}", *chunk_idx + 1)
    };
    *chunk_idx += 1;
    let addr = join(path, &name);
    let text = String::from_utf8_lossy(out).into_owned();
    out.clear();
    walker.rows(addr, text, None, 1);
    true
}

fn flatten_value(prefix: &str, val: &Value, depth: usize, first: &mut bool, out: &mut Vec<u8>) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Null => {}
        Value::Bool(b) => {
            if !prefix.is_empty() {
                push_kv(out, first, prefix, if *b { "true" } else { "false" });
            }
        }
        Value::Number(n) => {
            if !prefix.is_empty() {
                push_kv(out, first, prefix, &n.to_string());
            }
        }
        Value::String(s) => {
            if !s.is_empty() {
                push_kv(out, first, prefix, s);
            }
        }
        Value::Array(items) => {
            for item in items {
                flatten_value(prefix, item, depth + 1, first, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let next_key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_value(&next_key, v, depth + 1, first, out);
            }
        }
    }
}

fn push_kv(out: &mut Vec<u8>, first: &mut bool, key: &str, val: &str) {
    if !*first {
        out.push(b' ');
    }
    *first = false;
    if !key.is_empty() {
        append_sanitized(out, key.as_bytes());
        out.push(b'=');
    }
    append_sanitized(out, val.as_bytes());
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
                veripii_core::ScanUnit::Text { content, .. } => {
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
}
