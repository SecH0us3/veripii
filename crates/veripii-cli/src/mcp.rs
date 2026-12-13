//! MCP server: tools an AI agent calls to check text, files and diffs before
//! it writes or sends them.
//!
//! It speaks JSON-RPC 2.0 over stdin and stdout, one message per line. Like
//! the hook, nothing it writes may contain a matched value: findings name
//! the rule and the place, never the data. A model decides itself whether to
//! call a tool, so this is a convenience, not a guard; the hook is the guard.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use veripii_core::Verdict;

use crate::agent_hook::{MAX_FILE_BYTES, OPENED_EXTENSIONS, OPENED_MAGIC, UNOPENED_EXTENSIONS};
use crate::mcp_install::plain;
use crate::scanner::{Hit, Scan, Scanner, ScannerOverrides};

/// Protocol versions this server speaks, the newest first.
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Longer messages are refused without being kept in memory.
const MAX_MESSAGE: u64 = 16 * 1024 * 1024;
/// Text given to a tool, at most as much as a file.
const MAX_TEXT: usize = MAX_FILE_BYTES as usize;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

const INSTRUCTIONS: &str = "Checks text, files and diffs for personal and card data \
(names, emails, phone numbers, IDs, card numbers) on this machine. Call scan_text, \
scan_file or scan_diff before writing, committing or sending data, and redact_text to get \
a copy with the values replaced. Results name the rule and the place, never the value.";

/// Runs the server until stdin ends. Returns the exit code.
pub fn run(roots: &[PathBuf], explicit_config: Option<&Path>, overrides: ScannerOverrides) -> i32 {
    let given = if roots.is_empty() {
        let Ok(current) = std::env::current_dir() else {
            eprintln!("veripii: the current folder cannot be opened; pass --root DIR");
            return 2;
        };
        // Desktop apps start servers in the root of the disk: every file
        // on it would count as part of the project.
        if current.parent().is_none() {
            eprintln!(
                "veripii: the current folder is the root of the disk; name the folders \
                 to check with --root DIR"
            );
            return 2;
        }
        vec![current]
    } else {
        roots.to_vec()
    };
    let mut folders = Vec::new();
    for root in &given {
        match root.canonicalize() {
            Ok(real) if real.is_dir() => {
                if !folders.contains(&real) {
                    folders.push(real);
                }
            }
            _ => {
                eprintln!("veripii: the folder '{}' cannot be opened", root.display());
                return 2;
            }
        }
    }
    let scanner = match Scanner::new_with_overrides(&folders[0], explicit_config, overrides) {
        Ok(scanner) => scanner,
        Err(message) => {
            eprintln!("veripii: {message}");
            return 2;
        }
    };
    let server = Server {
        scanner,
        roots: folders,
    };
    server.serve(std::io::stdin().lock(), &mut std::io::stdout().lock())
}

struct Server {
    scanner: Scanner,
    /// Canonical folders whose files may be read; the first is the project.
    roots: Vec<PathBuf>,
}

/// A failed request: a JSON-RPC error code and message.
type Failure = (i64, String);

impl Server {
    fn serve(&self, mut input: impl BufRead, out: &mut impl Write) -> i32 {
        loop {
            let mut line = Vec::new();
            match (&mut input)
                .take(MAX_MESSAGE + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => return 0,
                Ok(_) => {}
                Err(_) => return 2,
            }
            let reply = if line.len() as u64 > MAX_MESSAGE {
                if !line.ends_with(b"\n") && input.skip_until(b'\n').is_err() {
                    return 2;
                }
                Some(error(&Value::Null, INVALID_REQUEST, "message too large"))
            } else if line.trim_ascii().is_empty() {
                None
            } else {
                self.handle(&line)
            };
            if let Some(reply) = reply {
                let written = writeln!(out, "{reply}").and_then(|()| out.flush());
                if written.is_err() {
                    return 2;
                }
            }
        }
    }

    /// The reply to one message, or `None` for a notification.
    fn handle(&self, line: &[u8]) -> Option<Value> {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return Some(error(&Value::Null, PARSE_ERROR, "parse error"));
        };
        let Some(object) = message.as_object() else {
            return Some(error(&Value::Null, INVALID_REQUEST, "not a request"));
        };
        let id = object.get("id").cloned();
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            // A reply to something this server never asks: ignored.
            return id
                .filter(|_| !object.contains_key("result") && !object.contains_key("error"))
                .map(|id| error(&id, INVALID_REQUEST, "no method"));
        };
        // Notifications (initialized, cancelled) need no reply.
        let id = id?;
        let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = match method {
            "initialize" => Ok(initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools(&self.roots)})),
            "tools/call" => self.call(&params),
            "prompts/list" => Ok(json!({"prompts": prompts()})),
            "prompts/get" => self.prompt(&params),
            _ => Err((METHOD_NOT_FOUND, format!("unknown method '{method}'"))),
        };
        Some(match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => error(&id, code, &message),
        })
    }

    fn call(&self, params: &Value) -> Result<Value, Failure> {
        let name = params["name"].as_str().unwrap_or_default();
        let empty = Map::new();
        let arguments = match &params["arguments"] {
            Value::Null => &empty,
            Value::Object(arguments) => arguments,
            _ => return Err((INVALID_PARAMS, "arguments must be an object".to_string())),
        };
        let text = |key: &str| -> Result<&str, Failure> {
            arguments.get(key).and_then(Value::as_str).ok_or_else(|| {
                (
                    INVALID_PARAMS,
                    format!("'{name}' needs the string argument '{key}'"),
                )
            })
        };
        let label = arguments
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<text>");
        let outcome = match name {
            "scan_text" => self.scan_text(text("text")?, label),
            "redact_text" => self.redact_text(text("text")?, label),
            "scan_file" => self.scan_file(text("path")?),
            "scan_diff" => self.scan_diff(text("diff")?),
            _ => return Err((INVALID_PARAMS, format!("unknown tool '{name}'"))),
        };
        Ok(match outcome {
            Ok(report) => json!({
                "content": [{"type": "text", "text": report.to_string()}],
                "structuredContent": report,
            }),
            // A tool that ran and failed: the model reads why.
            Err(message) => json!({
                "content": [{"type": "text", "text": message}],
                "isError": true,
            }),
        })
    }

    /// A prompt runs the check when the person picks it, so the result
    /// does not depend on the model choosing to call a tool. The message
    /// holds the result only: a checked text is not repeated.
    fn prompt(&self, params: &Value) -> Result<Value, Failure> {
        let name = params["name"].as_str().unwrap_or_default();
        let argument = |key: &str| -> Result<&str, Failure> {
            params["arguments"][key]
                .as_str()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    (
                        INVALID_PARAMS,
                        format!("'{name}' needs the argument '{key}'"),
                    )
                })
        };
        let (scanned, opening) = match name {
            "check_file" => {
                let path = argument("path")?;
                (
                    self.scan_file(path),
                    format!("veripii checked the file '{path}'."),
                )
            }
            "check_text" => (
                self.scan_text(argument("text")?, "<text>"),
                "veripii checked a text, which is not included here.".to_string(),
            ),
            _ => return Err((INVALID_PARAMS, format!("unknown prompt '{name}'"))),
        };
        let report = scanned.map_err(|message| (INVALID_PARAMS, message))?;
        let text = format!(
            "{opening} Verdict: {}. {}",
            report["verdict"].as_str().unwrap_or_default(),
            report["summary"].as_str().unwrap_or_default()
        );
        Ok(json!({
            "description": "The result of a veripii check",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }))
    }

    fn scan_text(&self, text: &str, label: &str) -> Result<Value, String> {
        if text.len() > MAX_TEXT {
            return Err("the text is too large to check (over 10 MB)".to_string());
        }
        let scan = self.scanner.scan(text.as_bytes(), Path::new(label))?;
        Ok(report(&scan))
    }

    fn redact_text(&self, text: &str, label: &str) -> Result<Value, String> {
        if text.len() > MAX_TEXT {
            return Err("the text is too large to check (over 10 MB)".to_string());
        }
        let name = Path::new(label);
        let scan = self.scanner.scan(text.as_bytes(), name)?;
        let redacted = redact(&self.scanner, text, name, &scan);
        let mut out = report(&scan);
        out["redacted_text"] = json!(redacted);
        Ok(out)
    }

    fn scan_file(&self, path: &str) -> Result<Value, String> {
        let outside_err = || {
            format!(
                "'{path}' is outside the folders this server checks ({}); only files inside \
                 them are checked",
                folder_list(&self.roots)
            )
        };
        let given = Path::new(path);
        let has_parent_dir = given
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        // An absolute path whose nearest existing ancestor resolves inside one of
        // our roots is genuinely inside the allowed folders (so NotFound means "does not exist").
        let inside_root_ancestor = given.is_absolute()
            && !has_parent_dir
            && given
                .ancestors()
                .skip(1)
                .find_map(|p| p.canonicalize().ok())
                .is_some_and(|p| self.roots.iter().any(|r| p.starts_with(r)));
        let may_escape = has_parent_dir || (given.is_absolute() && !inside_root_ancestor);
        // A relative path is looked up in each folder in turn.
        let candidates: Vec<PathBuf> = if given.is_absolute() {
            vec![given.to_path_buf()]
        } else {
            self.roots.iter().map(|r| r.join(given)).collect()
        };
        let mut opened = Err(if may_escape {
            outside_err()
        } else {
            format!("'{path}' does not exist")
        });
        for candidate in candidates {
            match candidate.canonicalize() {
                Ok(real) => {
                    opened = Ok(real);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    opened = Err(if may_escape {
                        outside_err()
                    } else {
                        format!("'{path}' cannot be opened: {}", e.kind())
                    });
                }
            }
        }
        let real = opened?;
        // Links are followed first, so none leads out of the folders.
        let Some(root) = self.roots.iter().find(|r| real.starts_with(r)) else {
            return Err(outside_err());
        };
        let shown = if self.roots.len() == 1 {
            real.strip_prefix(root).unwrap_or(&real).to_path_buf()
        } else {
            plain(&real)
        };
        let metadata = std::fs::metadata(&real)
            .map_err(|e| format!("'{path}' cannot be opened: {}", e.kind()))?;
        if !metadata.is_file() {
            return Err(format!("'{path}' is not a regular file"));
        }
        let extension = real
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let unread = |reason: &str| Ok(unchecked(&shown, reason));
        if UNOPENED_EXTENSIONS.contains(&extension.as_str()) {
            return unread("unsupported");
        }
        let off = !self.scanner.extract_containers;
        if off && OPENED_EXTENSIONS.contains(&extension.as_str()) {
            return unread("containers_off");
        }
        if metadata.len() > MAX_FILE_BYTES {
            return Err(format!("'{path}' is too large to check (over 10 MB)"));
        }
        let Some(content) = std::fs::File::open(&real)
            .and_then(|f| crate::agent_hook::read_bounded(f, MAX_FILE_BYTES))
            .map_err(|e| format!("'{path}' cannot be read: {}", e.kind()))?
        else {
            return Err(format!("'{path}' is too large to check (over 10 MB)"));
        };
        if off && OPENED_MAGIC.iter().any(|m| content.starts_with(m)) {
            return unread("containers_off");
        }
        let scan = self.scanner.scan(&content, &shown)?;
        Ok(report(&scan))
    }

    fn scan_diff(&self, diff: &str) -> Result<Value, String> {
        if diff.len() > MAX_TEXT {
            return Err("the diff is too large to check (over 10 MB)".to_string());
        }
        let units = veripii_sources::units_from_patch(diff.as_bytes()).map_err(|_| {
            "this is not a diff veripii can read; pass the output of `git diff`".to_string()
        })?;
        let looks_like_diff = ["diff --git ", "+++ "]
            .iter()
            .any(|header| diff.starts_with(header) || diff.contains(&format!("\n{header}")));
        if units.is_empty() && !looks_like_diff {
            return Err("no file changes found; pass the output of `git diff`".to_string());
        }
        let scan = self.scanner.scan_units(units)?;
        Ok(report(&scan))
    }
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn initialize(params: &Value) -> Value {
    let asked = params["protocolVersion"].as_str().unwrap_or_default();
    let version = VERSIONS
        .iter()
        .find(|v| **v == asked)
        .unwrap_or(&VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": {"listChanged": false},
            "prompts": {"listChanged": false},
        },
        "serverInfo": {"name": "veripii", "version": env!("CARGO_PKG_VERSION")},
        "instructions": INSTRUCTIONS,
    })
}

fn folder_list(roots: &[PathBuf]) -> String {
    roots
        .iter()
        .map(|r| plain(r).display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn tools(roots: &[PathBuf]) -> Value {
    let folders = folder_list(roots);
    let scan_file = format!(
        "Check a file on this machine, including documents, spreadsheets, archives, SQLite \
         databases and PDF files. This server reads the file itself; no other file access is \
         needed. Only files inside these folders can be checked: {folders}. Returns the rules \
         that matched and where, never the values."
    );
    let path = format!(
        "Path relative to the folder ({folders}; each is tried in turn), or an absolute \
         path inside one of them"
    );
    let name = json!({
        "type": "string",
        "description": "A file name for the text, such as people.csv: the extension picks \
                        rules for tables and file types",
    });
    let tool = |name: &str, description: &str, input: Value, redacts: bool| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": input,
            "outputSchema": output_schema(redacts),
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
        })
    };
    json!([
        tool(
            "scan_text",
            "Check text for personal and card data. Returns the rules that matched and \
             where (line, column), never the values.",
            json!({"type": "object", "properties": {
                "text": {"type": "string", "description": "The text to check"},
                "name": name,
            }, "required": ["text"]}),
            false,
        ),
        tool(
            "scan_file",
            &scan_file,
            json!({"type": "object", "properties": {
                "path": {"type": "string", "description": path},
            }, "required": ["path"]}),
            false,
        ),
        tool(
            "scan_diff",
            "Check the lines a unified diff adds (the output of `git diff`). Removed lines \
             and context are not reported. Returns the rules that matched and where.",
            json!({"type": "object", "properties": {
                "diff": {"type": "string", "description": "The diff to check"},
            }, "required": ["diff"]}),
            false,
        ),
        tool(
            "redact_text",
            "Return a copy of the text with personal and card data replaced by markers \
             such as [veripii:pci.pan].",
            json!({"type": "object", "properties": {
                "text": {"type": "string", "description": "The text to redact"},
                "name": name,
            }, "required": ["text"]}),
            true,
        ),
    ])
}

fn prompts() -> Value {
    json!([
        {
            "name": "check_file",
            "title": "Check a file with veripii",
            "description": "Check a file for personal and card data before you share it. \
                            Only the result reaches the chat.",
            "arguments": [{"name": "path", "description": "The file to check",
                           "required": true}],
        },
        {
            "name": "check_text",
            "title": "Check text with veripii",
            "description": "Check text for personal and card data before you send it. Only \
                            the result reaches the chat, not the text.",
            "arguments": [{"name": "text", "description": "The text to check",
                           "required": true}],
        },
    ])
}

fn output_schema(redacts: bool) -> Value {
    let mut properties = json!({
        "verdict": {"type": "string",
                    "enum": ["clean", "warn", "block", "hard_block", "unchecked"],
                    "description": "The worst finding; unchecked when nothing was found but \
                                    some part could not be read"},
        "findings": {"type": "array", "items": {"type": "object", "properties": {
            "rule_id": {"type": "string"},
            "category": {"type": "string"},
            "verdict": {"type": "string"},
            "path": {"type": "string"},
            "place": {"type": "string",
                      "description": "The part of a document, archive or database"},
            "line": {"type": "integer"},
            "column": {"type": "integer"},
        }, "required": ["rule_id", "category", "verdict", "path"]}},
        "skipped": {"type": "array", "items": {"type": "object", "properties": {
            "place": {"type": "string"},
            "reason": {"type": "string"},
        }, "required": ["place", "reason"]}},
        "summary": {"type": "string"},
    });
    let mut required = vec!["verdict", "findings", "skipped", "summary"];
    if redacts {
        properties["redacted_text"] = json!({"type": "string"});
        required.push("redacted_text");
    }
    json!({"type": "object", "properties": properties, "required": required})
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::HardBlock => "hard_block",
        Verdict::Block => "block",
        Verdict::Warn => "warn",
        Verdict::SuppressedByAi | Verdict::Ignored => "clean",
    }
}

fn rank(verdict: &str) -> u8 {
    match verdict {
        "hard_block" => 4,
        "block" => 3,
        "warn" => 2,
        "unchecked" => 1,
        _ => 0,
    }
}

/// The result of a scan, without any value.
fn report(scan: &Scan) -> Value {
    let findings: Vec<Value> = scan.hits.iter().map(finding).collect();
    let skipped: Vec<Value> = scan
        .skipped
        .iter()
        .map(|(place, reason)| json!({"place": place, "reason": reason}))
        .collect();
    let mut verdict = scan
        .hits
        .iter()
        .map(|h| verdict_name(h.verdict))
        .max_by_key(|v| rank(v))
        .unwrap_or("clean");
    if verdict == "clean" && !skipped.is_empty() {
        verdict = "unchecked";
    }
    json!({
        "verdict": verdict,
        "findings": findings,
        "skipped": skipped,
        "summary": summary(scan),
    })
}

fn finding(hit: &Hit) -> Value {
    let mut out = json!({
        "rule_id": hit.rule_id,
        "category": hit.category,
        "verdict": verdict_name(hit.verdict),
        "path": hit.path,
    });
    if let Some(place) = &hit.place {
        out["place"] = json!(place);
    }
    if let Some(line) = hit.line {
        out["line"] = json!(line);
    }
    if let Some(column) = hit.column {
        out["column"] = json!(column);
    }
    out
}

fn summary(scan: &Scan) -> String {
    let mut parts = Vec::new();
    if scan.hits.is_empty() {
        parts.push("No personal or card data found.".to_string());
    } else {
        let mut items: Vec<String> = Vec::new();
        for hit in &scan.hits {
            let item = match (&hit.place, hit.line) {
                (Some(place), Some(line)) => format!("{} ({place}, line {line})", hit.rule_id),
                (Some(place), None) => format!("{} ({place})", hit.rule_id),
                (None, Some(line)) => format!("{} (line {line})", hit.rule_id),
                (None, None) => hit.rule_id.clone(),
            };
            if !items.contains(&item) {
                items.push(item);
            }
        }
        let more = items.len().saturating_sub(10);
        items.truncate(10);
        let mut text = format!("Found: {}", items.join(", "));
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
        text.push_str(". Values are not shown.");
        parts.push(text);
    }
    if !scan.skipped.is_empty() {
        let items: Vec<String> = scan
            .skipped
            .iter()
            .take(5)
            .map(|(place, reason)| format!("{place} ({reason})"))
            .collect();
        parts.push(format!("Not checked: {}.", items.join(", ")));
    }
    parts.join(" ")
}

/// A file that was not read at all.
fn unchecked(shown: &Path, reason: &str) -> Value {
    let place = shown.display().to_string();
    json!({
        "verdict": "unchecked",
        "findings": [],
        "skipped": [{"place": place, "reason": reason}],
        "summary": format!("Not checked: {place} ({reason})."),
    })
}

const HIDDEN_TEXT: &str = "[veripii: text hidden, it could not be checked]";

/// `text` with every finding replaced. Matches are replaced where they are;
/// what a second scan still finds is hidden by line, and if that is not
/// enough, the whole text is hidden.
fn redact(scanner: &Scanner, text: &str, name: &Path, scan: &Scan) -> String {
    if !scan.skipped.is_empty() {
        return HIDDEN_TEXT.to_string();
    }
    if scan.hits.is_empty() {
        return text.to_string();
    }
    let hidden_all = || format!("[veripii: text hidden, {}]", rules_of(&scan.hits));
    if scan.hits.iter().any(|h| h.place.is_some()) {
        return hidden_all();
    }
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let mut spans: Vec<Vec<(usize, usize, &str)>> = vec![Vec::new(); lines.len()];
    for hit in &scan.hits {
        if let (Some(line), Some(column)) = (hit.line, hit.column)
            && let Some(slot) = (line as usize)
                .checked_sub(1)
                .and_then(|i| spans.get_mut(i))
            && let Some(start) = (column as usize).checked_sub(1)
            && hit.length > 0
        {
            slot.push((start, start + hit.length, &hit.rule_id));
        }
    }
    for (line, spans) in lines.iter_mut().zip(spans) {
        if !spans.is_empty() {
            *line =
                replace_spans(line, spans).unwrap_or_else(|| "[veripii: line hidden]".to_string());
        }
    }
    let mut cleaned = lines.join("\n");
    for _ in 0..2 {
        let Ok(again) = scanner.scan(cleaned.as_bytes(), name) else {
            return hidden_all();
        };
        if again.hits.is_empty() && again.skipped.is_empty() {
            return cleaned;
        }
        // Rules over several lines or a whole table: hide the lines.
        let mut lines: Vec<String> = cleaned.split('\n').map(str::to_string).collect();
        for hit in &again.hits {
            match hit
                .line
                .and_then(|n| lines.get_mut((n as usize).checked_sub(1)?))
            {
                Some(slot) => *slot = format!("[veripii: line hidden, {}]", hit.rule_id),
                None => return hidden_all(),
            }
        }
        cleaned = lines.join("\n");
    }
    hidden_all()
}

/// `line` with each byte range `start..end` replaced by a marker for its
/// rule; overlapping ranges become one marker. `None` when a range is not on
/// character boundaries of the line.
fn replace_spans(line: &str, mut spans: Vec<(usize, usize, &str)>) -> Option<String> {
    spans.sort_by_key(|s| s.0);
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (start, end, rule) in spans {
        line.get(start..end)?;
        if start < at {
            // Overlaps a match that is already replaced: extend it.
            at = at.max(end);
            continue;
        }
        out.push_str(line.get(at..start)?);
        out.push_str(&format!("[veripii:{rule}]"));
        at = end;
    }
    out.push_str(line.get(at..)?);
    Some(out)
}

fn rules_of(hits: &[Hit]) -> String {
    let mut rules: Vec<&str> = Vec::new();
    for hit in hits {
        if !rules.contains(&hit.rule_id.as_str()) {
            rules.push(&hit.rule_id);
        }
    }
    rules.join(", ")
}

#[cfg(test)]
mod tests {
    use super::replace_spans;

    #[test]
    fn spans_are_replaced_in_place() {
        assert_eq!(
            replace_spans("pay 1234 now", vec![(4, 8, "pci.pan")]).as_deref(),
            Some("pay [veripii:pci.pan] now")
        );
        // Two matches, given out of order.
        assert_eq!(
            replace_spans("a 12 b 34", vec![(7, 9, "y"), (2, 4, "x")]).as_deref(),
            Some("a [veripii:x] b [veripii:y]")
        );
    }

    #[test]
    fn overlapping_spans_become_one_marker() {
        assert_eq!(
            replace_spans("x 123456 y", vec![(2, 6, "a"), (4, 8, "b")]).as_deref(),
            Some("x [veripii:a] y")
        );
        // The second ends inside a two-byte letter.
        assert_eq!(
            replace_spans("x 12é y", vec![(2, 4, "a"), (3, 5, "b")]),
            None
        );
    }

    #[test]
    fn ranges_off_the_line_or_inside_a_letter_are_refused() {
        assert_eq!(replace_spans("short", vec![(2, 40, "a")]), None);
        assert_eq!(replace_spans("é1234", vec![(1, 3, "a")]), None);
        assert_eq!(
            replace_spans("é1234", vec![(2, 6, "a")]).as_deref(),
            Some("é[veripii:a]")
        );
    }

    #[test]
    fn scan_file_hides_existence_outside_roots_and_redact_handles_non_ascii() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("allowed");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, "hello\n").unwrap();
        let missing = dir.path().join("does_not_exist.txt");

        let server = super::Server {
            roots: vec![root.canonicalize().unwrap()],
            scanner: crate::scanner::Scanner::new(&root, None).unwrap(),
        };
        let err_existing = server.scan_file(outside.to_str().unwrap()).unwrap_err();
        let err_missing = server.scan_file(missing.to_str().unwrap()).unwrap_err();
        let err_parent = server.scan_file("../does_not_exist.txt").unwrap_err();
        let err_missing_inside = server
            .scan_file(root.join("missing_inside.txt").to_str().unwrap())
            .unwrap_err();
        let err_missing_nested_inside = server
            .scan_file(root.join("missing_dir/missing_file.txt").to_str().unwrap())
            .unwrap_err();
        assert!(err_existing.contains("is outside the folders"));
        assert!(err_missing.contains("is outside the folders"));
        assert!(err_parent.contains("is outside the folders"));
        assert!(
            err_missing_inside.contains("does not exist"),
            "{err_missing_inside}"
        );
        assert!(
            err_missing_nested_inside.contains("does not exist"),
            "{err_missing_nested_inside}"
        );

        // Non-ASCII prefix before an email must redact the full address with zero leakage.
        let redacted = server
            .redact_text("почта: alice.smith@acme-corp.io", "<text>")
            .unwrap();
        let out = redacted["redacted_text"].as_str().unwrap();
        assert_eq!(out, "почта: [veripii:contact.email]");
        assert!(!out.contains("acme-corp.io"));
    }
}
