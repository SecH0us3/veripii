//! Hooks for AI coding agents: stop personal data before it reaches the model.
//!
//! Nothing written here may contain a matched value: answers go back to the model.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::scanner::{Scanner, ScannerOverrides};

pub(crate) const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const HOOK_TIMEOUT_SECONDS: u64 = 10;
/// Time for one PDF file inside the hook, well under `HOOK_TIMEOUT_SECONDS`.
#[cfg(feature = "pdf")]
pub(crate) const HOOK_PDF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Offline OCR budget inside the 10-second agent hook (`HOOK_PDF_TIMEOUT + HOOK_OCR_TIMEOUT < 10s`).
pub(crate) const HOOK_OCR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);
/// Cap scanned PDF pages per hook check to stay within `HOOK_TIMEOUT_SECONDS`.
pub(crate) const HOOK_OCR_MAX_PDF_PAGES: usize = 3;
/// First Claude Code version that honours `"onFailure": "block"`.
const MIN_CLAUDE_VERSION: [u64; 3] = [2, 1, 295];

/// Documents, archives and databases that often hold customer data but cannot be opened yet.
/// Keynote files are not listed because `.key` is also a PEM key.
pub(crate) const UNOPENED_EXTENSIONS: &[&str] = &[
    "doc", "xls", "xlsb", "ppt", "pages", "numbers", "pst", "mdb", "accdb", "dump", "bak",
];

/// Opened when `extract_containers` is on; denied unread when it is off.
pub(crate) const OPENED_EXTENSIONS: &[&str] = &[
    "pdf", "docx", "docm", "xlsx", "xlsm", "pptx", "odt", "ods", "odp", "zip", "7z", "rar", "tar",
    "gz", "tgz", "sqlite", "sqlite3", "db", "parquet", "avro", "orc", "arrow", "arrows", "feather",
    "zst", "zstd", "tzst", "xz", "txz", "bz2", "tbz2", "tbz", "msg", "jar", "war", "ear", "aar",
    "apk", "aab", "ipa", "whl", "egg", "nupkg", "vsix", "xpi", "jmod",
];
/// `.eml` and `.mbox` are not listed: they are text and still checked as
/// such when opening is turned off.
pub(crate) const OPENED_MAGIC: &[&[u8]] = &[
    b"%PDF-",
    b"PK\x03\x04",
    b"7z\xBC\xAF\x27\x1C",
    b"Rar!\x1A\x07\x00",
    b"Rar!\x1A\x07\x01\x00",
    b"SQLite format 3\0",
    b"PAR1",
    b"Obj\x01",
    b"ARROW1\0\0",
    b"\x28\xb5\x2f\xfd",
    b"\xfd7zXZ\0",
    b"BZh",
];

/// Magic check that also handles formats whose short ASCII prefixes (`ORC`,
/// `FEA1`) can appear in ordinary text files.
fn is_opened_magic(content: &[u8]) -> bool {
    if OPENED_MAGIC.iter().any(|m| content.starts_with(m)) {
        return true;
    }
    if content.starts_with(b"FEA1") && content.contains(&0) {
        return true;
    }
    if content.starts_with(b"ORC")
        && content.len() >= 4
        && !content[3].is_ascii_alphabetic()
        && content.contains(&0)
    {
        return true;
    }
    false
}

/// Parts of a file that may stay unchecked: pictures and deleted rows. The
/// agent reads pictures as pictures, which no hook checks anyway.
pub(crate) const UNCHECKED_BUT_ALLOWED: &[&str] = &[
    "binary",
    "no_text",
    "ocr_unavailable",
    "deleted_rows",
    "old_versions",
];

pub(crate) const READ_REDACTED_HINT: &str = "Use the veripii MCP tool 'read_redacted_file' (mode: pseudonymize) if connected to read a safe copy without exposing PII.";

/// The agent that sends hook events; each expects its own answers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
    Cursor,
}

impl Agent {
    fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
            Agent::Cursor => "cursor",
        }
    }

    /// The hook command with `program` as the first word.
    fn command(self, program: &str) -> String {
        format!("{program} hook --agent {}", self.name())
    }

    /// Whether `command` is our hook for this agent, whatever the program
    /// is called: `veripii` or a path to it, quoted or not.
    fn is_our_command(self, command: &str) -> bool {
        let Some(program) = command.strip_suffix(&format!(" hook --agent {}", self.name())) else {
            return false;
        };
        let program = program.trim().trim_matches('"').trim_matches('\'');
        let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
        name.eq_ignore_ascii_case("veripii") || name.eq_ignore_ascii_case("veripii.exe")
    }
}

/// A program path as one shell word. On Unix agents run hook commands
/// with `sh` or `bash`, where double quotes keep a path with spaces whole.
/// On Windows the shell may be PowerShell, which does not run a quoted
/// program followed by arguments, so such paths are refused there.
fn shell_word(path: &str, windows: bool) -> Result<String, String> {
    let separator = if windows { '\\' } else { '/' };
    let plain = |c: char| c.is_ascii_alphanumeric() || c == separator || "._-+:,@".contains(c);
    if path.chars().all(plain) {
        return Ok(path.to_string());
    }
    let refused = |what: &str| {
        Err(format!(
            "the path '{path}' cannot be written as one shell word ({what}); \
             put veripii in a folder on PATH and install without --absolute-path, \
             or move it to a folder whose name has none"
        ))
    };
    if windows {
        return refused("spaces or other special characters");
    }
    if path.chars().any(|c| "\"$`\\!\n\r".contains(c)) {
        return refused("quotes, $, `, \\ or !");
    }
    Ok(format!("\"{path}\""))
}

/// Whether a program called `name` is in a folder of PATH.
fn on_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        dir.join(name).is_file() || (cfg!(windows) && dir.join(format!("{name}.exe")).is_file())
    })
}

pub(crate) enum FileCheck {
    Allow,
    /// Allowed, but the user should know it was not checked.
    Unchecked(String),
    Deny(String),
}

pub(crate) fn resolve(cwd: &Path, path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    cwd.join(path)
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Reads at most `limit` bytes from `reader`; returns `Ok(None)` if the stream
/// contains more than `limit` bytes (catching files that grow after `metadata()`
/// or virtual files reporting length 0).
pub(crate) fn read_bounded(reader: impl Read, limit: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut content = Vec::new();
    reader.take(limit + 1).read_to_end(&mut content)?;
    if content.len() as u64 > limit {
        return Ok(None);
    }
    Ok(Some(content))
}

pub(crate) fn check_file(scanner: &Scanner, cwd: &Path, path: &Path) -> Result<FileCheck, String> {
    let shown = path.strip_prefix(cwd).unwrap_or(path);
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        // The agent's own read will report a missing file.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileCheck::Allow),
        Err(e) => return Err(format!("cannot open '{}': {}", shown.display(), e.kind())),
    };
    if metadata.is_dir() {
        return Ok(FileCheck::Allow);
    }
    let deny = |why: &str| {
        Ok(FileCheck::Deny(format!(
            "veripii: '{}' {why}",
            shown.display()
        )))
    };
    if !metadata.is_file() {
        return deny("is not a regular file and cannot be checked");
    }
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if UNOPENED_EXTENSIONS.contains(&extension.as_str()) {
        return deny("is a document, archive or database in a format veripii cannot open yet");
    }
    let turned_off = "is a document, archive or database, and opening them is turned off \
                      (extract_containers = false)";
    if !scanner.extract_containers && OPENED_EXTENSIONS.contains(&extension.as_str()) {
        return deny(turned_off);
    }
    if metadata.len() > MAX_FILE_BYTES {
        return deny("is too large to check (over 10 MB)");
    }
    let Some(content) = File::open(path)
        .and_then(|f| read_bounded(f, MAX_FILE_BYTES))
        .map_err(|e| format!("cannot read '{}': {}", shown.display(), e.kind()))?
    else {
        return deny("is too large to check (over 10 MB)");
    };
    if !scanner.extract_containers && is_opened_magic(&content) {
        return deny(turned_off);
    }
    let scan = scanner.scan(&content, shown)?;
    if !scan.found.is_empty() {
        let shown_safe = scan
            .hits
            .iter()
            .filter_map(|h| {
                let outer = h.path.split("!/").next().unwrap_or(&h.path);
                outer.contains("[REDACTED]").then_some(outer.to_string())
            })
            .max_by_key(String::len)
            .unwrap_or_else(|| shown.display().to_string());
        let is_text = !content.contains(&0)
            && std::str::from_utf8(&content).is_ok()
            && !OPENED_EXTENSIONS.contains(&extension.as_str())
            && !is_opened_magic(&content);
        let hint = if is_text {
            format!(". {READ_REDACTED_HINT}")
        } else {
            String::new()
        };
        return Ok(FileCheck::Deny(format!(
            "veripii: '{shown_safe}' contains personal or card data: {}{hint}",
            scan.describe()
        )));
    }
    let (allowed, unchecked): (Vec<_>, Vec<_>) = scan
        .skipped
        .iter()
        .partition(|(_, reason)| UNCHECKED_BUT_ALLOWED.contains(&reason.as_str()));
    if !unchecked.is_empty() {
        return deny(&format!(
            "has parts that could not be checked: {}",
            describe_skipped(&unchecked)
        ));
    }
    if !allowed.is_empty() {
        let what = if allowed.len() == 1 && allowed[0].0 == shown.display().to_string() {
            match allowed[0].1.as_str() {
                "no_text" => "holds only pictures, which were not checked".to_string(),
                "ocr_unavailable" => {
                    "is an image and offline OCR is not available here".to_string()
                }
                "deleted_rows" => "may hold deleted rows, which were not checked".to_string(),
                _ => "is binary and was not checked".to_string(),
            }
        } else {
            format!(
                "has parts that were not checked: {}",
                describe_skipped(&allowed)
            )
        };
        return Ok(FileCheck::Unchecked(format!(
            "veripii: '{}' {what}",
            shown.display()
        )));
    }
    Ok(FileCheck::Allow)
}

/// `report.pdf!/page-3 (no_text)`, at most five, then how many more.
fn describe_skipped(parts: &[&(String, String)]) -> String {
    let mut items: Vec<String> = Vec::new();
    for (place, reason) in parts {
        let item = format!("{place} ({reason})");
        if !items.contains(&item) {
            items.push(item);
        }
    }
    let more = items.len().saturating_sub(5);
    items.truncate(5);
    let mut text = items.join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// Paths written as `@path` or `@"path with spaces"`. Claude Code attaches these
/// files to the prompt without any tool call, so no Read hook sees them.
pub(crate) fn mentioned_files(cwd: &Path, prompt: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for (index, _) in prompt.match_indices('@') {
        // `user@host` is not a mention.
        if prompt[..index]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric())
        {
            continue;
        }
        let rest = &prompt[index + 1..];
        let token = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or(""),
            None => rest.split(char::is_whitespace).next().unwrap_or(""),
        };
        let mut candidate = token;
        loop {
            if candidate.is_empty() {
                break;
            }
            let without_range = candidate.split("#L").next().unwrap_or(candidate);
            let path = resolve(cwd, without_range);
            if path.is_file() {
                files.push(path);
                break;
            }
            // Drop trailing punctuation: "look at @a.txt, please".
            match candidate.char_indices().next_back() {
                Some((at, c)) if !c.is_alphanumeric() => candidate = &candidate[..at],
                _ => break,
            }
        }
    }
    dedup_paths(&mut files);
    files
}

fn dedup_paths(files: &mut Vec<PathBuf>) {
    let mut seen = std::collections::HashSet::with_capacity(files.len());
    files.retain(|p| seen.insert(p.clone()));
}

/// Every string and number: data can arrive unquoted, for example `{"card": 4532...}`.
pub(crate) fn collect_text(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(items) => items.iter().for_each(|v| collect_text(v, out)),
        Value::Object(map) => map.values().for_each(|v| collect_text(v, out)),
        _ => {}
    }
}

/// Protocol words and image bytes that must stay intact. Anything else under
/// these keys is checked like any other value.
fn is_protocol_value(key: &str, value: &str) -> bool {
    match key {
        "type" | "mode" => value.chars().all(|c| c.is_ascii_alphabetic() || c == '_'),
        "base64" => {
            value.len() > 40
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        }
        _ => false,
    }
}

/// Applies `change` to every string and number, keeping the structure Claude Code expects.
///
/// No value may change its JSON type: Claude Code silently drops a replacement
/// that does not fit the tool's schema and shows the original output instead.
/// A number that needs hiding becomes `0`.
pub(crate) fn map_values(value: &Value, change: &mut dyn FnMut(&str) -> Option<String>) -> Value {
    match value {
        Value::String(s) => Value::String(change(s).unwrap_or_else(|| s.clone())),
        Value::Number(n) => match change(&n.to_string()) {
            Some(_) => Value::from(0),
            None => value.clone(),
        },
        Value::Array(items) => Value::Array(items.iter().map(|v| map_values(v, change)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, v)| {
                    let keep = v.as_str().is_some_and(|s| is_protocol_value(key, s));
                    let new = if keep {
                        v.clone()
                    } else {
                        map_values(v, change)
                    };
                    (key.clone(), new)
                })
                .collect::<Map<_, _>>(),
        ),
        other => other.clone(),
    }
}

pub(crate) const HIDDEN: &str = "[veripii: hidden, this output could not be checked]";

/// Returns the replacement for a string, or `None` when it is clean.
pub(crate) fn redact(scanner: &Scanner, text: &str, name: &Path) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let Ok(scan) = scanner.scan(text.as_bytes(), name) else {
        return Some(HIDDEN.to_string());
    };
    if !scan.skipped.is_empty() {
        return Some(HIDDEN.to_string());
    }
    if scan.found.is_empty() {
        return None;
    }
    // Lines of a document inside the output are not lines of the output.
    if scan.found.iter().any(|(_, place, _)| place.is_some()) {
        return Some(format!("[veripii: output hidden, {}]", scan.describe()));
    }
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    for (rule, _, line) in &scan.found {
        if let Some(slot) = line.and_then(|n| lines.get_mut((n as usize).checked_sub(1)?)) {
            *slot = format!("[veripii: line hidden, {rule}]");
        }
    }
    let cleaned = lines.join("\n");
    // Table-level findings can span lines: if anything is left, hide everything.
    match scanner.scan(cleaned.as_bytes(), name) {
        Ok(again) if again.found.is_empty() => Some(cleaned),
        _ => Some(format!("[veripii: output hidden, {}]", scan.describe())),
    }
}

fn deny_tool(reason: &str) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
}

fn block_prompt(reason: &str) -> Value {
    // Without suppression Claude Code echoes the prompt, data included, next to the reason.
    json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": true,
        },
    })
}

fn replace_output(output: Value) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": output,
    }})
}

/// The prompt and the files it mentions with `@`, plus `attached` files.
/// Returns why it is blocked, or the warnings for files not checked.
pub(crate) fn check_prompt(
    scanner: &Scanner,
    cwd: &Path,
    prompt: &str,
    attached: &[PathBuf],
) -> Result<Result<Vec<String>, String>, String> {
    let scan = scanner.scan(prompt.as_bytes(), Path::new("<prompt>"))?;
    if !scan.found.is_empty() {
        return Ok(Err(format!(
            "veripii: the prompt contains personal or card data: {}",
            scan.describe()
        )));
    }
    let mut files = mentioned_files(cwd, prompt);
    files.extend(attached.iter().cloned());
    dedup_paths(&mut files);
    let mut warnings = Vec::new();
    for file in files {
        match check_file(scanner, cwd, &file)? {
            FileCheck::Allow => {}
            FileCheck::Unchecked(why) => warnings.push(why),
            FileCheck::Deny(why) => return Ok(Err(why)),
        }
    }
    Ok(Ok(warnings))
}

/// Why the arguments of a tool call are denied, if they are.
pub(crate) fn check_tool_input(scanner: &Scanner, input: &Value) -> Result<Option<String>, String> {
    let mut strings = Vec::new();
    collect_text(input, &mut strings);
    let scan = scanner.scan(strings.join("\n").as_bytes(), Path::new("<tool-input>"))?;
    Ok((!scan.found.is_empty()).then(|| {
        format!(
            "veripii: the arguments contain personal or card data: {}",
            scan.describe()
        )
    }))
}

fn on_prompt(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Option<Value>, String> {
    let prompt = event["prompt"]
        .as_str()
        .ok_or("UserPromptSubmit event has no prompt")?;
    Ok(match check_prompt(scanner, cwd, prompt, &[])? {
        Err(why) => Some(block_prompt(&why)),
        Ok(warnings) if warnings.is_empty() => None,
        Ok(warnings) => Some(json!({"systemMessage": warnings.join("; ")})),
    })
}

fn on_pre_tool(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Option<Value>, String> {
    let tool = event["tool_name"]
        .as_str()
        .ok_or("PreToolUse event has no tool_name")?;
    let input = &event["tool_input"];
    if tool == "Read" {
        let path = input["file_path"].as_str().ok_or("Read has no file_path")?;
        return Ok(match check_file(scanner, cwd, &resolve(cwd, path))? {
            FileCheck::Allow => None,
            FileCheck::Unchecked(why) => Some(json!({"systemMessage": why})),
            FileCheck::Deny(why) => Some(deny_tool(&why)),
        });
    }
    Ok(check_tool_input(scanner, input)?.map(|why| deny_tool(&why)))
}

fn on_post_tool(scanner: &Scanner, cwd: &Path, event: &Value) -> Option<Value> {
    let response = event.get("tool_response")?;
    // A file name lets CSV headers and path ignores work for file tools.
    let name = event["tool_input"]["file_path"]
        .as_str()
        .map(|p| {
            let path = resolve(cwd, p);
            path.strip_prefix(cwd).unwrap_or(&path).to_path_buf()
        })
        .unwrap_or_else(|| PathBuf::from("<tool-output>"));
    let new = map_values(response, &mut |text| redact(scanner, text, &name));
    (new != *response).then(|| replace_output(new))
}

pub(crate) fn emit(answer: &Value) -> i32 {
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{answer}").and_then(|()| out.flush()) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Handles one hook event from stdin. Exit code 2 makes the agent block the action.
pub fn run(agent: Agent, explicit_config: Option<&Path>, overrides: ScannerOverrides) -> i32 {
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        eprintln!("veripii: cannot read the hook event");
        return 2;
    }
    let Ok(event) = serde_json::from_str::<Value>(&raw) else {
        eprintln!("veripii: the hook event is not valid JSON");
        return 2;
    };
    let kind = event["hook_event_name"].as_str().unwrap_or("");
    // Cursor names the open folders instead of a working directory for some events.
    let cwd = event["cwd"]
        .as_str()
        .or_else(|| event["workspace_roots"][0].as_str())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    if agent != Agent::Claude {
        return crate::codex_cursor_hook::run(
            agent,
            Scanner::new_with_overrides(&cwd, explicit_config, overrides),
            &cwd,
            kind,
            &event,
        );
    }
    let answer = Scanner::new_with_overrides(&cwd, explicit_config, overrides).and_then(
        |scanner| match kind {
            "UserPromptSubmit" => on_prompt(&scanner, &cwd, &event),
            "PreToolUse" => on_pre_tool(&scanner, &cwd, &event),
            "PostToolUse" => Ok(on_post_tool(&scanner, &cwd, &event)),
            _ => Err("unsupported hook event".to_string()),
        },
    );
    match answer {
        Ok(Some(answer)) => emit(&answer),
        Ok(None) => 0,
        // The tool has already run: exit 2 would not hide its output.
        Err(_) if kind == "PostToolUse" => {
            let hidden = map_values(&event["tool_response"], &mut |text| {
                (!text.is_empty()).then(|| HIDDEN.to_string())
            });
            emit(&replace_output(hidden))
        }
        Err(message) => {
            eprintln!("veripii: {message}");
            2
        }
    }
}

/// The events to hook and whether a failure of the hook must block.
fn events(agent: Agent) -> &'static [(&'static str, bool)] {
    match agent {
        Agent::Claude | Agent::Codex => &[
            ("UserPromptSubmit", true),
            ("PreToolUse", true),
            ("PostToolUse", false),
        ],
        Agent::Cursor => &[
            ("beforeSubmitPrompt", true),
            ("beforeReadFile", true),
            ("preToolUse", true),
            ("postToolUse", false),
        ],
    }
}

/// One entry for an event, with only the fields the agent documents:
/// Codex ignores a hook whose fields it does not know.
fn our_hook(agent: Agent, blocking: bool, command: &str) -> Value {
    match agent {
        Agent::Claude => {
            let mut hook = json!({
                "type": "command",
                "command": command,
                "timeout": HOOK_TIMEOUT_SECONDS,
            });
            // Without this Claude Code lets the action through when the hook itself fails.
            if blocking {
                hook["onFailure"] = json!("block");
            }
            json!({"hooks": [hook]})
        }
        Agent::Codex => json!({"hooks": [{
            "type": "command",
            "command": command,
            "timeout": HOOK_TIMEOUT_SECONDS,
        }]}),
        Agent::Cursor => {
            let mut hook = json!({"command": command, "timeout": HOOK_TIMEOUT_SECONDS});
            // Without this Cursor lets the action through when the hook crashes or times out.
            if blocking {
                hook["failClosed"] = json!(true);
            }
            hook
        }
    }
}

/// The hooks inside an entry of an event list that run our command.
fn our_hooks(agent: Agent, entry: &mut Value) -> Vec<&mut Value> {
    let ours = |hook: &Value| {
        hook["command"]
            .as_str()
            .is_some_and(|c| agent.is_our_command(c))
    };
    match agent {
        Agent::Cursor => {
            if ours(entry) {
                vec![entry]
            } else {
                Vec::new()
            }
        }
        Agent::Claude | Agent::Codex => match entry["hooks"].as_array_mut() {
            Some(hooks) => hooks.iter_mut().filter(|h| ours(h)).collect(),
            None => Vec::new(),
        },
    }
}

/// Adds the missing hook entries, points existing ones at `command`, and
/// returns what was added or changed.
fn add_hooks(
    agent: Agent,
    settings: &mut Value,
    command: &str,
) -> Result<Map<String, Value>, String> {
    let root = settings
        .as_object_mut()
        .ok_or("settings must be a JSON object")?;
    if agent == Agent::Cursor {
        root.entry("version").or_insert_with(|| json!(1));
    }
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("\"hooks\" must be a JSON object")?;
    let mut added = Map::new();
    for &(event, blocking) in events(agent) {
        let list = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("\"hooks.{event}\" must be a JSON array"))?;
        let mut found = false;
        let mut changed = Vec::new();
        for entry in list.iter_mut() {
            let mut touched = false;
            for hook in our_hooks(agent, entry) {
                found = true;
                if hook["command"] != command {
                    hook["command"] = json!(command);
                    touched = true;
                }
                if blocking {
                    match agent {
                        Agent::Claude if hook["onFailure"] != "block" => {
                            hook["onFailure"] = json!("block");
                            touched = true;
                        }
                        Agent::Cursor if hook["failClosed"] != true => {
                            hook["failClosed"] = json!(true);
                            touched = true;
                        }
                        _ => {}
                    }
                }
            }
            if touched {
                changed.push(entry.clone());
            }
        }
        if !found {
            let entry = our_hook(agent, blocking, command);
            list.push(entry.clone());
            changed.push(entry);
        }
        if !changed.is_empty() {
            added.insert(event.to_string(), Value::Array(changed));
        }
    }
    Ok(added)
}

fn claude_version_warning() -> Option<String> {
    let minimum = MIN_CLAUDE_VERSION.map(|n| n.to_string()).join(".");
    let version = std::process::Command::new("claude")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            let mut parts = text.split_whitespace().next()?.split('.');
            Some([
                parts.next()?.parse::<u64>().ok()?,
                parts.next()?.parse::<u64>().ok()?,
                parts.next()?.parse::<u64>().ok()?,
            ])
        });
    match version {
        Some(v) if v >= MIN_CLAUDE_VERSION => None,
        _ => Some(format!(
            "WARNING: Claude Code {minimum} or newer is needed. Older versions let the action through when the hook fails."
        )),
    }
}

fn settings_path(agent: Agent, user_scope: bool) -> Result<PathBuf, String> {
    let (dir, file, env) = match agent {
        Agent::Claude => (".claude", "settings.json", Some("CLAUDE_CONFIG_DIR")),
        Agent::Codex => (".codex", "hooks.json", Some("CODEX_HOME")),
        Agent::Cursor => (".cursor", "hooks.json", None),
    };
    if !user_scope {
        return Ok(PathBuf::from(dir).join(file));
    }
    if let Some(home) = env.and_then(std::env::var_os).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(file));
    }
    home_dir()
        .map(|h| h.join(dir).join(file))
        .ok_or_else(|| "cannot find the home directory".to_string())
}

fn write_settings(path: &Path, settings: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    write_file(path, &format!("{text}\n"))
}

/// Moves `target` aside to `backup`, renames `tmp` into `target`, and restores
/// `backup` if the second rename fails (used on Windows where `rename` does not
/// overwrite an existing file).
#[cfg(any(windows, test))]
fn replace_via_backup(
    tmp: &Path,
    target: &Path,
    backup: &Path,
    mut rename_fn: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if let Err(e) = rename_fn(target, backup) {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    match rename_fn(tmp, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(backup);
            Ok(())
        }
        Err(e) => {
            let _ = rename_fn(backup, target);
            let _ = std::fs::remove_file(tmp);
            Err(e)
        }
    }
}

/// Replaces `path` with `text` in one step, keeping its permissions.
pub(crate) fn write_file(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let fail = |e: std::io::Error| format!("cannot write '{}': {e}", path.display());
    // Follow a symlinked settings file instead of replacing the link.
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(fail)?;
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = target.file_name().unwrap_or_default();
    let mut created = None;
    for attempt in 0u32..32 {
        let mut name = base.to_os_string();
        name.push(format!(".veripii-{pid}-{nanos}-{attempt}"));
        let candidate = target.with_file_name(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(fail(e)),
        }
    }
    let (tmp, mut file) = created.ok_or_else(|| {
        format!(
            "cannot write '{}': could not create temporary file",
            path.display()
        )
    })?;
    if let Err(e) = file.write_all(text.as_bytes()).and_then(|()| file.flush()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(e));
    }
    drop(file);
    if let Ok(metadata) = std::fs::metadata(&target)
        && let Err(e) = std::fs::set_permissions(&tmp, metadata.permissions())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(e));
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        #[cfg(windows)]
        if target.exists() {
            let mut backup_name = base.to_os_string();
            backup_name.push(format!(".veripii-bak-{pid}-{nanos}"));
            let backup = target.with_file_name(backup_name);
            return replace_via_backup(&tmp, &target, &backup, |from, to| {
                std::fs::rename(from, to)
            })
            .map_err(fail);
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(e));
    }
    Ok(())
}

fn try_install(agent: Agent, user_scope: bool, absolute: bool, yes: bool) -> Result<(), String> {
    let path = settings_path(agent, user_scope)?;
    let program = if absolute {
        let exe = crate::mcp_install::absolute_command()?;
        shell_word(&exe.to_string_lossy(), cfg!(windows))?
    } else {
        "veripii".to_string()
    };
    let command = agent.command(&program);
    let mut settings = match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            format!(
                "'{}' is not valid JSON, not touching it: {e}",
                path.display()
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(format!("cannot read '{}': {e}", path.display())),
    };
    let added = add_hooks(agent, &mut settings, &command)?;
    if !absolute && !on_path("veripii") {
        let agent_name = match agent {
            Agent::Claude => "Claude Code",
            Agent::Codex => "Codex",
            Agent::Cursor => "Cursor",
        };
        eprintln!(
            "WARNING: `veripii` is not on PATH here. {agent_name} may let actions \
             through when it cannot find the hook command. Run this again with \
             --absolute-path to write the full path of this binary."
        );
    }
    if agent == Agent::Claude
        && let Some(warning) = claude_version_warning()
    {
        eprintln!("{warning}");
    }
    if added.is_empty() {
        println!("veripii hooks are already in '{}'.", path.display());
        return Ok(());
    }
    let preview =
        serde_json::to_string_pretty(&json!({"hooks": added})).map_err(|e| e.to_string())?;
    println!(
        "These entries will be added to or changed in '{}':\n{preview}",
        path.display()
    );
    confirm(yes)?;
    write_settings(&path, &settings)?;
    println!("Saved '{}'.", path.display());
    if agent == Agent::Codex {
        println!(
            "Codex runs new hooks only after you trust them: open Codex and review them with /hooks."
        );
        if !user_scope {
            println!("Codex reads project hooks only in a project you trust.");
        }
    }
    Ok(())
}

/// Asks before a change, unless `yes`. No answer means no.
pub(crate) fn confirm(yes: bool) -> Result<(), String> {
    if yes {
        return Ok(());
    }
    print!("Apply? [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    if matches!(answer.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err("nothing was changed".to_string())
    }
}

pub fn install(agent: Agent, user_scope: bool, absolute: bool, yes: bool) -> i32 {
    match try_install(agent, user_scope, absolute, yes) {
        Ok(()) => {
            veripii_sources::prewarm_ocr_backend();
            0
        }
        Err(message) => {
            eprintln!("veripii: {message}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Agent, shell_word};

    #[test]
    fn our_command_is_found_in_every_form() {
        let ours = |c: &str| Agent::Claude.is_our_command(c);
        assert!(ours("veripii hook --agent claude"));
        assert!(ours("/opt/homebrew/bin/veripii hook --agent claude"));
        assert!(ours("\"/Users/a b/bin/veripii\" hook --agent claude"));
        assert!(ours(r"C:\Tools\veripii.exe hook --agent claude"));
        assert!(!ours("veripii hook --agent codex"));
        assert!(!ours("./my-veripii-wrapper hook --agent claude"));
        assert!(!ours("veripii hook --agent claude --extra"));
        assert!(Agent::Cursor.is_our_command("veripii hook --agent cursor"));
    }

    #[test]
    fn paths_become_one_shell_word() {
        let unix = |p: &str| shell_word(p, false);
        assert_eq!(
            unix("/opt/homebrew/bin/veripii").unwrap(),
            "/opt/homebrew/bin/veripii"
        );
        assert_eq!(
            unix("/Users/a b/bin/veripii").unwrap(),
            "\"/Users/a b/bin/veripii\""
        );
        assert_eq!(unix("/opt/x&y/veripii").unwrap(), "\"/opt/x&y/veripii\"");
        for bad in [
            "/a\"b/veripii",
            "/$HOME/veripii",
            "/a`b`/veripii",
            r"/a\b/veripii",
        ] {
            assert!(unix(bad).is_err(), "{bad}");
        }

        let windows = |p: &str| shell_word(p, true);
        assert_eq!(
            windows(r"C:\Users\a\scoop\shims\veripii.exe").unwrap(),
            r"C:\Users\a\scoop\shims\veripii.exe"
        );
        assert!(windows(r"C:\Program Files\veripii\veripii.exe").is_err());
        assert!(windows("/opt/veripii").is_err());
    }

    #[test]
    fn write_file_replaces_existing_without_leaking_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, "{\"old\":true}\n").unwrap();
        super::write_file(&target, "{\"new\":true}\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "{\"new\":true}\n"
        );
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1, "unexpected leftover files: {entries:?}");
    }

    #[test]
    fn replace_via_backup_swaps_existing_file_and_removes_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("settings.json");
        let tmp = dir.path().join("settings.json.veripii-tmp");
        let backup = dir.path().join("settings.json.veripii-bak");
        std::fs::write(&target, "{\"old\":true}\n").unwrap();
        std::fs::write(&tmp, "{\"new\":true}\n").unwrap();

        super::replace_via_backup(&tmp, &target, &backup, |from, to| std::fs::rename(from, to))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "{\"new\":true}\n"
        );
        assert!(!tmp.exists(), "temp file must be moved away");
        assert!(!backup.exists(), "backup file must be removed after swap");
    }

    #[test]
    fn replace_via_backup_restores_original_when_second_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("settings.json");
        let tmp = dir.path().join("settings.json.veripii-tmp");
        let backup = dir.path().join("settings.json.veripii-bak");
        std::fs::write(&target, "{\"old\":true}\n").unwrap();
        std::fs::write(&tmp, "{\"new\":true}\n").unwrap();

        let mut calls = 0u32;
        let err = super::replace_via_backup(&tmp, &target, &backup, |from, to| {
            calls += 1;
            if calls == 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated second rename failure",
                ));
            }
            std::fs::rename(from, to)
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "{\"old\":true}\n",
            "original settings file must be restored from backup"
        );
        assert!(!tmp.exists(), "temp file must be cleaned up on failure");
        assert!(!backup.exists(), "backup file must be moved back to target");
    }

    #[test]
    fn read_bounded_rejects_streams_over_limit() {
        let exact = super::read_bounded(std::io::Cursor::new(b"12345"), 5).unwrap();
        assert_eq!(exact.as_deref(), Some(b"12345".as_slice()));
        let over = super::read_bounded(std::io::Cursor::new(b"123456"), 5).unwrap();
        assert!(over.is_none());
    }

    #[test]
    fn add_hooks_upgrades_existing_entries_with_fail_closed_fields() {
        let cmd = Agent::Claude.command("veripii");
        let mut settings = serde_json::json!({
            "hooks": {
                "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": cmd}]}],
                "UserPromptSubmit": [{"hooks": [{"type": "command", "command": cmd}]}],
                "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": cmd}]}]
            }
        });
        let changed = super::add_hooks(Agent::Claude, &mut settings, &cmd).unwrap();
        assert!(changed.contains_key("PreToolUse"));
        assert!(changed.contains_key("UserPromptSubmit"));
        assert!(!changed.contains_key("PostToolUse"));
        assert_eq!(
            settings["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"],
            "block"
        );
    }

    #[test]
    fn mentioned_files_deduplicates_non_adjacent_paths() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        std::fs::write(&a, "1").unwrap();
        std::fs::write(&b, "2").unwrap();
        let files = super::mentioned_files(dir.path(), "check @a.txt and @b.txt then @a.txt");
        assert_eq!(files, vec![a, b]);
    }

    #[test]
    fn check_file_deny_on_text_pii_includes_read_redacted_hint() {
        let pan = format!("{}{}", "45320151", "12830366");
        let dir = tempfile::tempdir().unwrap();
        let text_file = dir.path().join("customers.txt");
        std::fs::write(&text_file, format!("card: {pan}\n")).unwrap();
        let scanner = super::Scanner::new(dir.path(), None).unwrap();
        match super::check_file(&scanner, dir.path(), &text_file).unwrap() {
            super::FileCheck::Deny(reason) => {
                assert!(
                    reason.contains(super::READ_REDACTED_HINT),
                    "missing hint in: {reason}"
                );
                assert!(!reason.contains(&pan));
            }
            _ => panic!("expected Deny for text file with card number"),
        }
    }
}
