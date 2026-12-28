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
use zeroize::Zeroizing;

use crate::agent_hook::{MAX_FILE_BYTES, OPENED_EXTENSIONS, OPENED_MAGIC, UNOPENED_EXTENSIONS};
use crate::mcp_install::plain;
use crate::redact::{RedactMode, RedactOptions, redact_with_options};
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

const DEFAULT_OFFSET_LINES: usize = 1;
const DEFAULT_LIMIT_LINES: usize = 500;
const MAX_LIMIT_LINES: usize = 2000;
const DEFAULT_MAX_BYTES: usize = 65_536;
const MAX_MAX_BYTES: usize = 262_144;
const MAX_RETURNED_FINDINGS: usize = 200;

const INSTRUCTIONS: &str = "Checks text, files and diffs for personal and card data \
(names, emails, phone numbers, IDs, card numbers) on this machine. Call scan_text, \
scan_file or scan_diff before writing, committing or sending data, redact_text to get \
a copy with the values replaced, and read_redacted_file to safely read a text file \
with personal data replaced by consistent pseudonyms. Results name the rule and the \
place, never the value.";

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
        pseudonym_key: veripii_core::pseudonym_key(),
    };
    server.serve(std::io::stdin().lock(), &mut std::io::stdout().lock())
}

struct Server {
    scanner: Scanner,
    /// Canonical folders whose files may be read; the first is the project.
    roots: Vec<PathBuf>,
    /// Session key for consistent pseudonyms across tool calls.
    pseudonym_key: Zeroizing<[u8; 32]>,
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
            "redact_text" => {
                let mode = parse_mode(arguments.get("mode"), RedactMode::Marker)?;
                self.redact_text(text("text")?, label, mode)
            }
            "read_redacted_file" => {
                let mode = parse_mode(arguments.get("mode"), RedactMode::Pseudonymize)?;
                let offset_lines = parse_positive_int(
                    arguments.get("offset_lines"),
                    "offset_lines",
                    DEFAULT_OFFSET_LINES,
                )?;
                let limit_lines = parse_positive_int(
                    arguments.get("limit_lines"),
                    "limit_lines",
                    DEFAULT_LIMIT_LINES,
                )?
                .min(MAX_LIMIT_LINES);
                let offset_bytes =
                    parse_non_negative_int(arguments.get("offset_bytes"), "offset_bytes", 0)?;
                let max_bytes =
                    parse_positive_int(arguments.get("max_bytes"), "max_bytes", DEFAULT_MAX_BYTES)?
                        .min(MAX_MAX_BYTES);
                self.read_redacted_file(
                    text("path")?,
                    mode,
                    offset_lines,
                    offset_bytes,
                    limit_lines,
                    max_bytes,
                )
            }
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

    fn redact_text(&self, text: &str, label: &str, mode: RedactMode) -> Result<Value, String> {
        if text.len() > MAX_TEXT {
            return Err("the text is too large to check (over 10 MB)".to_string());
        }
        let name = Path::new(label);
        let mode_str = mode_name(mode);
        if self.scanner.is_excluded(name) {
            let mut out = unchecked(name, "excluded");
            out["redacted_text"] = json!("");
            out["redacted_count"] = json!(0);
            out["mode"] = json!(mode_str);
            return Ok(out);
        }
        let scan = self.scanner.scan(text.as_bytes(), name)?;
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode,
            pseudonym_key: Some(&self.pseudonym_key),
        };
        let result = redact_with_options(&self.scanner, text, name, &scan, &opts);
        let scan_summary = summary(&scan);
        let mut out = report_with_summary(&scan, scan_summary.clone());
        out["redacted_text"] = json!(result.text);
        out["redacted_count"] = json!(result.redacted_count);
        out["mode"] = json!(mode_str);
        out["summary"] = json!(format!(
            "{scan_summary} Redacted {} finding(s) (mode: {mode_str}).",
            result.redacted_count
        ));
        Ok(out)
    }

    fn resolve_confined_file(
        &self,
        path: &str,
    ) -> Result<(PathBuf, PathBuf, std::fs::Metadata), String> {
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
        let metadata = std::fs::symlink_metadata(&real)
            .map_err(|e| format!("'{path}' cannot be opened: {}", e.kind()))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!("'{path}' is not a regular file"));
        }
        Ok((real, shown, metadata))
    }

    fn read_confined_bytes(
        &self,
        path: &str,
        real: &Path,
        metadata: &std::fs::Metadata,
    ) -> Result<Vec<u8>, String> {
        if metadata.len() > MAX_FILE_BYTES {
            return Err(format!("'{path}' is too large to check (over 10 MB)"));
        }
        let file = std::fs::File::open(real)
            .map_err(|e| format!("'{path}' cannot be read: {}", e.kind()))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| format!("'{path}' cannot be read: {}", e.kind()))?;
        if !opened_meta.is_file() {
            return Err(format!("'{path}' is not a regular file"));
        }
        let Some(content) = crate::agent_hook::read_bounded(file, MAX_FILE_BYTES)
            .map_err(|e| format!("'{path}' cannot be read: {}", e.kind()))?
        else {
            return Err(format!("'{path}' is too large to check (over 10 MB)"));
        };
        Ok(content)
    }

    fn read_redacted_file(
        &self,
        path: &str,
        mode: RedactMode,
        offset_lines: usize,
        offset_bytes: usize,
        limit_lines: usize,
        max_bytes: usize,
    ) -> Result<Value, String> {
        let mode_str = mode_name(mode);
        let unchecked_redacted = |shown: &Path, reason: &str| {
            let mut out = unchecked(shown, reason);
            out["redacted_text"] = json!("");
            out["redacted_count"] = json!(0);
            out["mode"] = json!(mode_str);
            out["total_lines"] = json!(0);
            out["returned_lines"] = json!(0);
            out["total_findings"] = json!(0);
            out["findings_truncated"] = json!(false);
            out["partial_line"] = json!(false);
            out["next_byte_offset"] = Value::Null;
            out["truncated"] = json!(false);
            Ok(out)
        };
        let (real, shown, metadata) = self.resolve_confined_file(path)?;
        if self.scanner.is_excluded(&shown) || self.scanner.is_excluded(&real) {
            return unchecked_redacted(&shown, "excluded");
        }
        let extension = real
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if UNOPENED_EXTENSIONS.contains(&extension.as_str())
            || OPENED_EXTENSIONS.contains(&extension.as_str())
        {
            return unchecked_redacted(&shown, "unsupported");
        }
        let content = Zeroizing::new(self.read_confined_bytes(path, &real, &metadata)?);
        if OPENED_MAGIC.iter().any(|m| content.starts_with(m)) || content.contains(&0) {
            return unchecked_redacted(&shown, "binary");
        }
        let Ok(text) = std::str::from_utf8(&content) else {
            return unchecked_redacted(&shown, "binary");
        };
        // Scan and redact the ENTIRE file first so multi-line and table rules
        // (e.g. BIP-39 phrases, CSV headers) and the 2nd-pass check run on full context.
        let scan = self.scanner.scan(text.as_bytes(), &shown)?;
        if !scan.skipped.is_empty() {
            return unchecked_redacted(&shown, "unchecked");
        }
        let opts = RedactOptions {
            placeholder: None,
            block_only: false,
            mode,
            pseudonym_key: Some(&self.pseudonym_key),
        };
        let result = redact_with_options(&self.scanner, text, &shown, &scan, &opts);
        drop(content);

        let all_lines: Vec<&str> = if result.text.is_empty() {
            Vec::new()
        } else {
            result.text.split('\n').collect()
        };
        let total_lines = all_lines.len();
        let start = offset_lines.saturating_sub(1).min(total_lines);
        let end = start.saturating_add(limit_lines).min(total_lines);
        let full_slice = all_lines[start..end].join("\n");

        let mut byte_start = offset_bytes.min(full_slice.len());
        while byte_start < full_slice.len() && !full_slice.is_char_boundary(byte_start) {
            byte_start += 1;
        }
        let remaining = &full_slice[byte_start..];
        let mut sliced = remaining.to_string();
        let mut truncated = end < total_lines;
        let mut partial_line = false;
        let mut next_byte_offset: Option<usize> = None;
        let mut returned_lines = if sliced.is_empty() {
            0
        } else {
            end.saturating_sub(start)
        };
        if sliced.len() > max_bytes {
            let mut cut = max_bytes;
            while !sliced.is_char_boundary(cut) {
                cut -= 1;
            }
            if let Some(nl) = sliced[..cut].rfind('\n') {
                sliced.truncate(nl);
                returned_lines = if sliced.is_empty() {
                    0
                } else {
                    sliced.split('\n').count()
                };
                next_byte_offset = Some(byte_start + nl + 1);
            } else {
                sliced.truncate(cut);
                returned_lines = usize::from(!sliced.is_empty());
                partial_line = true;
                next_byte_offset = Some(byte_start + cut);
            }
            truncated = true;
        } else if byte_start > 0 {
            returned_lines = if sliced.is_empty() {
                0
            } else {
                sliced.split('\n').count()
            };
        }

        let skipped_newlines = full_slice[..byte_start]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        let page_start_line = start + 1 + skipped_newlines;
        let page_end_line = page_start_line + returned_lines.saturating_sub(1);
        let total_findings = scan.hits.len();
        let page_hits: Vec<&Hit> = scan
            .hits
            .iter()
            .filter(|h| match h.line {
                Some(line) if returned_lines > 0 => {
                    let l = line as usize;
                    l >= page_start_line && l <= page_end_line
                }
                Some(_) => false,
                None => true,
            })
            .collect();
        let findings_truncated =
            page_hits.len() > MAX_RETURNED_FINDINGS || page_hits.len() < total_findings;
        let findings: Vec<Value> = page_hits
            .into_iter()
            .take(MAX_RETURNED_FINDINGS)
            .map(finding)
            .collect();

        let scan_summary = summary(&scan);
        let mut out = report_with_summary(&scan, scan_summary.clone());
        out["findings"] = Value::Array(findings);
        out["total_findings"] = json!(total_findings);
        out["findings_truncated"] = json!(findings_truncated);
        out["redacted_text"] = json!(sliced);
        out["redacted_count"] = json!(result.redacted_count);
        out["mode"] = json!(mode_str);
        out["total_lines"] = json!(total_lines);
        out["returned_lines"] = json!(returned_lines);
        out["partial_line"] = json!(partial_line);
        out["next_byte_offset"] = json!(next_byte_offset);
        out["truncated"] = json!(truncated);
        out["summary"] = json!(format!(
            "{scan_summary} Redacted {} finding(s) (mode: {mode_str}, lines: {returned_lines}/{total_lines}{}).",
            result.redacted_count,
            if truncated { ", truncated" } else { "" }
        ));
        Ok(out)
    }

    fn scan_file(&self, path: &str) -> Result<Value, String> {
        let (real, shown, metadata) = self.resolve_confined_file(path)?;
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
        let content = self.read_confined_bytes(path, &real, &metadata)?;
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

fn mode_name(mode: RedactMode) -> &'static str {
    match mode {
        RedactMode::Marker => "marker",
        RedactMode::Pseudonymize => "pseudonymize",
    }
}

fn parse_mode(value: Option<&Value>, default: RedactMode) -> Result<RedactMode, Failure> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::String(s)) => match s.as_str() {
            "marker" => Ok(RedactMode::Marker),
            "pseudonymize" => Ok(RedactMode::Pseudonymize),
            _ => Err((
                INVALID_PARAMS,
                "'mode' must be 'marker' or 'pseudonymize'".to_string(),
            )),
        },
        _ => Err((
            INVALID_PARAMS,
            "'mode' must be a string ('marker' or 'pseudonymize')".to_string(),
        )),
    }
}

fn parse_positive_int(value: Option<&Value>, key: &str, default: usize) -> Result<usize, Failure> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) if v >= 1 => {
                usize::try_from(v).map_err(|_| (INVALID_PARAMS, format!("'{key}' is too large")))
            }
            _ => Err((INVALID_PARAMS, format!("'{key}' must be an integer >= 1"))),
        },
        _ => Err((INVALID_PARAMS, format!("'{key}' must be an integer >= 1"))),
    }
}

fn parse_non_negative_int(
    value: Option<&Value>,
    key: &str,
    default: usize,
) -> Result<usize, Failure> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => {
                usize::try_from(v).map_err(|_| (INVALID_PARAMS, format!("'{key}' is too large")))
            }
            None => Err((INVALID_PARAMS, format!("'{key}' must be an integer >= 0"))),
        },
        _ => Err((INVALID_PARAMS, format!("'{key}' must be an integer >= 0"))),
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
    let read_redacted_desc = format!(
        "Safely read a UTF-8 text file inside the allowed folders ({folders}) with personal \
         and card data replaced (default mode: pseudonymize, preserving structure and links \
         across lines and calls within the session, or across runs when VERIPII_FINGERPRINT_KEY \
         is set). Scans and validates the entire file before slicing. Binary, container, and \
         excluded_paths files are refused without leaking bytes. Lines or files explicitly \
         suppressed by veripii:allow, path_ignores, or built-in metadata ignores (such as \
         LICENSE or AUTHORS) are left unredacted."
    );
    let tool = |name: &str, description: &str, input: Value, output: Value| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": input,
            "outputSchema": output,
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
            output_schema(OutputKind::Scan),
        ),
        tool(
            "scan_file",
            &scan_file,
            json!({"type": "object", "properties": {
                "path": {"type": "string", "description": path},
            }, "required": ["path"]}),
            output_schema(OutputKind::Scan),
        ),
        tool(
            "scan_diff",
            "Check the lines a unified diff adds (the output of `git diff`). Removed lines \
             and context are not reported. Returns the rules that matched and where.",
            json!({"type": "object", "properties": {
                "diff": {"type": "string", "description": "The diff to check"},
            }, "required": ["diff"]}),
            output_schema(OutputKind::Scan),
        ),
        tool(
            "redact_text",
            "Return a copy of the text with personal and card data replaced by markers \
             such as [veripii:pci.pan] or consistent pseudonyms (mode: pseudonymize).",
            json!({"type": "object", "properties": {
                "text": {"type": "string", "description": "The text to redact"},
                "name": name,
                "mode": {
                    "type": "string",
                    "enum": ["marker", "pseudonymize"],
                    "default": "marker",
                    "description": "Replacement mode: static markers or consistent format-safe pseudonyms"
                },
            }, "required": ["text"]}),
            output_schema(OutputKind::RedactText),
        ),
        tool(
            "read_redacted_file",
            &read_redacted_desc,
            json!({"type": "object", "properties": {
                "path": {"type": "string", "description": path},
                "mode": {
                    "type": "string",
                    "enum": ["pseudonymize", "marker"],
                    "default": "pseudonymize",
                    "description": "Replacement mode: consistent format-safe pseudonyms (default) or static markers"
                },
                "offset_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "default": DEFAULT_OFFSET_LINES,
                    "description": "1-based starting line to return after full-file redaction"
                },
                "offset_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "0-based byte offset within the sliced lines, used with next_byte_offset to continue reading truncated lines"
                },
                "limit_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_LIMIT_LINES,
                    "default": DEFAULT_LIMIT_LINES,
                    "description": "Maximum number of lines to return (capped at 2000)"
                },
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_MAX_BYTES,
                    "default": DEFAULT_MAX_BYTES,
                    "description": "Maximum number of UTF-8 bytes of redacted text to return (capped at 262144)"
                },
            }, "required": ["path"]}),
            output_schema(OutputKind::ReadRedactedFile),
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

#[derive(Clone, Copy)]
enum OutputKind {
    Scan,
    RedactText,
    ReadRedactedFile,
}

fn output_schema(kind: OutputKind) -> Value {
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
    match kind {
        OutputKind::Scan => {}
        OutputKind::RedactText => {
            properties["redacted_text"] = json!({"type": "string"});
            properties["redacted_count"] = json!({"type": "integer"});
            properties["mode"] = json!({"type": "string", "enum": ["marker", "pseudonymize"]});
            required.extend(["redacted_text", "redacted_count", "mode"]);
        }
        OutputKind::ReadRedactedFile => {
            properties["redacted_text"] = json!({"type": "string"});
            properties["redacted_count"] = json!({"type": "integer"});
            properties["mode"] = json!({"type": "string", "enum": ["marker", "pseudonymize"]});
            properties["total_lines"] = json!({"type": "integer"});
            properties["returned_lines"] = json!({"type": "integer"});
            properties["total_findings"] = json!({"type": "integer"});
            properties["findings_truncated"] = json!({"type": "boolean"});
            properties["partial_line"] = json!({"type": "boolean"});
            properties["next_byte_offset"] = json!({"type": ["integer", "null"]});
            properties["truncated"] = json!({"type": "boolean"});
            required.extend([
                "redacted_text",
                "redacted_count",
                "mode",
                "total_lines",
                "returned_lines",
                "total_findings",
                "findings_truncated",
                "partial_line",
                "next_byte_offset",
                "truncated",
            ]);
        }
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
    report_with_summary(scan, summary(scan))
}

fn report_with_summary(scan: &Scan, scan_summary: String) -> Value {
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
        "summary": scan_summary,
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
        let mut seen = std::collections::HashSet::new();
        let mut items: Vec<String> = Vec::new();
        let mut more = 0usize;
        for hit in &scan.hits {
            let item = match (&hit.place, hit.line) {
                (Some(place), Some(line)) => format!("{} ({place}, line {line})", hit.rule_id),
                (Some(place), None) => format!("{} ({place})", hit.rule_id),
                (None, Some(line)) => format!("{} (line {line})", hit.rule_id),
                (None, None) => hit.rule_id.clone(),
            };
            if seen.insert(item.clone()) {
                if items.len() < 10 {
                    items.push(item);
                } else {
                    more += 1;
                }
            }
        }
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

#[cfg(test)]
mod tests {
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
            pseudonym_key: veripii_core::pseudonym_key(),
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
            .redact_text(
                "почта: alice.smith@acme-corp.io",
                "<text>",
                super::RedactMode::Marker,
            )
            .unwrap();
        let out = redacted["redacted_text"].as_str().unwrap();
        assert_eq!(out, "почта: [veripii:contact.email]");
        assert!(!out.contains("acme-corp.io"));
    }

    #[test]
    fn read_redacted_file_pseudonymizes_paginates_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "secret outside\n").unwrap();

        let pan = format!("{}{}", "45320151", "12830366");
        let f1 = root.join("a.json");
        let f2 = root.join("b.json");
        std::fs::write(
            &f1,
            format!(r#"{{"user":"alice.smith@acme-corp.io","card":"{pan}"}}"#),
        )
        .unwrap();
        std::fs::write(&f2, r#"{"user":"alice.smith@acme-corp.io"}"#).unwrap();

        let server = super::Server {
            roots: vec![root.canonicalize().unwrap()],
            scanner: crate::scanner::Scanner::new(&root, None).unwrap(),
            pseudonym_key: zeroize::Zeroizing::new([0x55u8; 32]),
        };

        // tools/list advertises 5 tools including read_redacted_file with readOnlyHint.
        let listed = super::tools(&server.roots);
        let arr = listed.as_array().unwrap();
        assert_eq!(arr.len(), 5);
        let rrf = arr
            .iter()
            .find(|t| t["name"] == "read_redacted_file")
            .unwrap();
        assert_eq!(rrf["annotations"]["readOnlyHint"], true);
        assert_eq!(rrf["annotations"]["openWorldHint"], false);

        // Consistent pseudonyms across two read_redacted_file calls and redact_text.
        let r1 = server
            .read_redacted_file("a.json", super::RedactMode::Pseudonymize, 1, 0, 500, 65536)
            .unwrap();
        let r2 = server
            .read_redacted_file("b.json", super::RedactMode::Pseudonymize, 1, 0, 500, 65536)
            .unwrap();
        let rt = server
            .redact_text(
                "alice.smith@acme-corp.io",
                "<text>",
                super::RedactMode::Pseudonymize,
            )
            .unwrap();
        let j1: serde_json::Value =
            serde_json::from_str(r1["redacted_text"].as_str().unwrap()).unwrap();
        let j2: serde_json::Value =
            serde_json::from_str(r2["redacted_text"].as_str().unwrap()).unwrap();
        assert_eq!(j1["user"], j2["user"]);
        assert_eq!(
            j1["user"].as_str().unwrap(),
            rt["redacted_text"].as_str().unwrap()
        );
        assert!(
            !r1["redacted_text"]
                .as_str()
                .unwrap()
                .contains("alice.smith")
        );
        assert!(!r1["redacted_text"].as_str().unwrap().contains(&pan));
        assert_eq!(r1["mode"], "pseudonymize");
        assert!(r1["redacted_count"].as_u64().unwrap() >= 2);
        assert_eq!(r1["truncated"], false);

        // Pagination slices AFTER full-file redaction (line 2..3).
        let multi = root.join("lines.txt");
        std::fs::write(&multi, "l1\nl2 alice.smith@acme-corp.io\nl3\nl4\n").unwrap();
        let sliced = server
            .read_redacted_file("lines.txt", super::RedactMode::Pseudonymize, 2, 0, 2, 65536)
            .unwrap();
        assert_eq!(sliced["total_lines"], 5);
        assert_eq!(sliced["returned_lines"], 2);
        assert_eq!(sliced["truncated"], true);
        let sliced_text = sliced["redacted_text"].as_str().unwrap();
        assert!(sliced_text.starts_with("l2 user_"));
        assert!(!sliced_text.contains("alice.smith"));

        // Single-line file larger than max_bytes returns partial_line + next_byte_offset.
        let long_line = root.join("long.txt");
        let content = "a".repeat(120);
        std::fs::write(&long_line, &content).unwrap();
        let chunk1 = server
            .read_redacted_file("long.txt", super::RedactMode::Pseudonymize, 1, 0, 500, 50)
            .unwrap();
        assert_eq!(chunk1["truncated"], true);
        assert_eq!(chunk1["partial_line"], true);
        let next_off = chunk1["next_byte_offset"].as_u64().unwrap() as usize;
        assert_eq!(next_off, 50);
        let chunk2 = server
            .read_redacted_file(
                "long.txt",
                super::RedactMode::Pseudonymize,
                1,
                next_off,
                500,
                100,
            )
            .unwrap();
        assert_eq!(chunk2["truncated"], false);
        assert_eq!(chunk2["partial_line"], false);
        assert_eq!(
            format!(
                "{}{}",
                chunk1["redacted_text"].as_str().unwrap(),
                chunk2["redacted_text"].as_str().unwrap()
            ),
            content
        );

        // Path traversal refused.
        assert!(
            server
                .read_redacted_file(
                    "../outside.txt",
                    super::RedactMode::Pseudonymize,
                    1,
                    0,
                    500,
                    65536
                )
                .is_err()
        );

        // Symlink escape refused.
        #[cfg(unix)]
        {
            let link = root.join("escape.txt");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(
                server
                    .read_redacted_file(
                        "escape.txt",
                        super::RedactMode::Pseudonymize,
                        1,
                        0,
                        500,
                        65536
                    )
                    .is_err()
            );
        }

        // Binary / ZIP / non-UTF-8 fail closed with unchecked verdict and empty text.
        let bin = root.join("blob.bin");
        std::fs::write(&bin, b"\x89PNG\r\n\x1a\n\x00\x01\x02SECRET").unwrap();
        let bin_res = server
            .read_redacted_file(
                "blob.bin",
                super::RedactMode::Pseudonymize,
                1,
                0,
                500,
                65536,
            )
            .unwrap();
        assert_eq!(bin_res["verdict"], "unchecked");
        assert_eq!(bin_res["redacted_text"], "");

        let zip_file = root.join("archive.zip");
        std::fs::write(&zip_file, b"PK\x03\x04not-text").unwrap();
        let zip_res = server
            .read_redacted_file(
                "archive.zip",
                super::RedactMode::Pseudonymize,
                1,
                0,
                500,
                65536,
            )
            .unwrap();
        assert_eq!(zip_res["verdict"], "unchecked");
        assert_eq!(zip_res["redacted_text"], "");
    }

    #[test]
    fn read_redacted_file_fails_closed_on_exclude_paths_and_caps_findings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir_all(root.join("data")).unwrap();
        std::fs::write(
            root.join("veripii.toml"),
            "[scan]\nexclude_paths = [\"data/**\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("data/secret.txt"),
            "email: alice.smith@acme-corp.io\n",
        )
        .unwrap();

        let server = super::Server {
            roots: vec![root.canonicalize().unwrap()],
            scanner: crate::scanner::Scanner::new(&root, None).unwrap(),
            pseudonym_key: zeroize::Zeroizing::new([0x66u8; 32]),
        };

        let excluded = server
            .read_redacted_file(
                "data/secret.txt",
                super::RedactMode::Pseudonymize,
                1,
                0,
                500,
                65536,
            )
            .unwrap();
        assert_eq!(excluded["verdict"], "unchecked");
        assert_eq!(excluded["redacted_text"], "");
        assert_eq!(excluded["skipped"][0]["reason"], "excluded");

        // scan_file keeps existing project-config semantics (clean when excluded, since it returns no content).
        let scanned = server.scan_file("data/secret.txt").unwrap();
        assert_eq!(scanned["verdict"], "clean");

        let mut many = String::new();
        for i in 0..250 {
            many.push_str(&format!("user{i}@acme-corp.io\n"));
        }
        std::fs::write(root.join("many.txt"), &many).unwrap();
        let res = server
            .read_redacted_file(
                "many.txt",
                super::RedactMode::Pseudonymize,
                1,
                0,
                500,
                65536,
            )
            .unwrap();
        assert!(res["total_findings"].as_u64().unwrap() >= 250);
        assert_eq!(
            res["findings"].as_array().unwrap().len(),
            super::MAX_RETURNED_FINDINGS
        );
        assert_eq!(res["findings_truncated"], true);

        // redact_text on an excluded path fails closed (unchecked, empty text).
        let rt_excluded = server
            .redact_text(
                "secret text",
                "data/secret.txt",
                super::RedactMode::Pseudonymize,
            )
            .unwrap();
        assert_eq!(rt_excluded["verdict"], "unchecked");
        assert_eq!(rt_excluded["redacted_text"], "");
        assert_eq!(rt_excluded["skipped"][0]["reason"], "excluded");

        // offset_bytes spanning a newline advances page_start_line for findings.
        let nl_file = root.join("offsets.txt");
        let e1 = format!("{}@{}", "first.person", "acme-corp.io");
        let e2 = format!("{}@{}", "second.person", "acme-corp.io");
        std::fs::write(&nl_file, format!("line1 {e1}\nline2 {e2}\n")).unwrap();
        let first_page = server
            .read_redacted_file("offsets.txt", super::RedactMode::Pseudonymize, 1, 0, 10, 40)
            .unwrap();
        let next = first_page["next_byte_offset"].as_u64().unwrap() as usize;
        let second_page = server
            .read_redacted_file(
                "offsets.txt",
                super::RedactMode::Pseudonymize,
                1,
                next,
                10,
                200,
            )
            .unwrap();
        let lines_in_findings: Vec<u64> = second_page["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["line"].as_u64())
            .collect();
        assert!(lines_in_findings.contains(&2), "{lines_in_findings:?}");
        assert!(!lines_in_findings.contains(&1), "{lines_in_findings:?}");
    }
}
