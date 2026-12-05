//! Hooks for AI coding agents: stop personal data before it reaches the model.
//!
//! Nothing written here may contain a matched value: answers go back to the model.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Map, Value, json};
use veripii_core::{
    Finding, NameEmailLineMode, NoopVerifier, PathIgnoreRule, ProgressEvent, ProgressSink,
    ReportError, Reporter, ScanConfig, ScanEngine, ScanSummary, ScanUnit, Source, SourceError,
    Verdict,
};
use veripii_sources::StdinSource;

use crate::load_effective_rules;

const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const HOOK_COMMAND: &str = "veripii hook --agent claude";
const HOOK_TIMEOUT_SECONDS: u64 = 10;
/// Time for one PDF file inside the hook, well under `HOOK_TIMEOUT_SECONDS`.
#[cfg(feature = "pdf")]
pub(crate) const HOOK_PDF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// First Claude Code version that honours `"onFailure": "block"`.
const MIN_CLAUDE_VERSION: [u64; 3] = [2, 1, 295];

/// Documents, archives and databases that often hold customer data but cannot be opened yet.
/// Keynote files are not listed because `.key` is also a PEM key.
const UNOPENED_EXTENSIONS: &[&str] = &[
    "doc", "xls", "xlsb", "ppt", "pages", "numbers", "pst", "bz2", "xz", "zst", "7z", "rar", "jar",
    "mdb", "accdb", "dump", "bak", "avro", "orc",
];

/// Containers with these documents, archives and tables are opened and judged
/// by what is inside, so the `binary.*` rule for the file type itself is off.
/// Database dumps and backups keep theirs: they cannot be opened.
const BINARY_RULES_KEPT: &[&str] = &["binary.pg_dump", "binary.database_backup"];

/// Opened when `extract_containers` is on; denied unread when it is off.
const OPENED_EXTENSIONS: &[&str] = &[
    "pdf", "docx", "docm", "xlsx", "xlsm", "pptx", "odt", "ods", "odp", "zip", "tar", "gz", "tgz",
    "sqlite", "sqlite3", "db", "parquet",
];
const OPENED_MAGIC: &[&[u8]] = &[b"%PDF-", b"PK\x03\x04", b"SQLite format 3\0", b"PAR1"];

/// Parts of a file that may stay unchecked: pictures and deleted rows. The
/// agent reads pictures as pictures, which no hook checks anyway.
const UNCHECKED_BUT_ALLOWED: &[&str] = &["binary", "no_text", "deleted_rows", "old_versions"];

struct Scanner {
    engine: ScanEngine,
    config: ScanConfig,
    extract_containers: bool,
}

/// Units already built in memory; the engine reads them once.
struct Units(Mutex<Option<Vec<ScanUnit>>>);

impl Source for Units {
    fn name(&self) -> &'static str {
        "agent-hook"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let units = self
            .0
            .lock()
            .ok()
            .and_then(|mut u| u.take())
            .ok_or_else(|| SourceError::Config("hook input was already consumed".to_string()))?;
        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

struct NoProgress;
impl ProgressSink for NoProgress {
    fn emit(&self, _event: ProgressEvent) {}
}

/// A blocking finding: rule id, the place inside a document, line.
type Found = (String, Option<String>, Option<u32>);

#[derive(Default)]
struct Collect(Vec<Found>);

impl Reporter for Collect {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.inline_allowed != Some(true)
            && matches!(finding.verdict, Verdict::Block | Verdict::HardBlock)
        {
            // Inside a document the path names the part: `report.docx!/word/document.xml`.
            let place = finding
                .location
                .container
                .is_some()
                .then(|| finding.location.path.display().to_string());
            self.0
                .push((finding.rule_id.clone(), place, finding.location.line));
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

struct Scan {
    found: Vec<Found>,
    /// Parts that were not read, as (place, reason).
    skipped: Vec<(String, String)>,
}

impl Scan {
    fn describe(&self) -> String {
        let mut items: Vec<String> = Vec::new();
        for (rule, place, line) in &self.found {
            let item = match (place, line) {
                (Some(place), Some(line)) => format!("{rule} ({place}, line {line})"),
                (Some(place), None) => format!("{rule} ({place})"),
                (None, Some(line)) => format!("{rule} (line {line})"),
                (None, None) => rule.clone(),
            };
            if !items.contains(&item) {
                items.push(item);
            }
        }
        let more = items.len().saturating_sub(10);
        items.truncate(10);
        let mut text = items.join(", ");
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
        text
    }
}

impl Scanner {
    fn new(cwd: &Path, explicit_config: Option<&Path>) -> Result<Self, String> {
        // The config belongs to the project the agent works in.
        let project_config = cwd.join("veripii.toml");
        let config_path = explicit_config
            .map(Path::to_path_buf)
            .or_else(|| project_config.exists().then_some(project_config));
        let (file_cfg, _, rules) = load_effective_rules(config_path.as_deref())?;
        let name_email_line = match file_cfg.scan.name_email_line.as_deref() {
            Some("block") | None => NameEmailLineMode::Block,
            Some("warn") => NameEmailLineMode::Warn,
            Some("off") => NameEmailLineMode::Off,
            Some(_) => return Err("invalid scan.name_email_line in config".to_string()),
        };
        let extract_containers = file_cfg.scan.extract_containers.unwrap_or(true);
        let enabled_binary_rules = extract_containers.then(|| {
            BINARY_RULES_KEPT
                .iter()
                .map(|r| r.to_string())
                .collect::<HashSet<_>>()
        });
        let config = ScanConfig {
            enabled_binary_rules,
            exclude_paths: file_cfg.scan.exclude_paths,
            custom_synthetic_values: file_cfg.allowlist.synthetic_values,
            decode_base64: file_cfg.scan.decode_base64.unwrap_or(false),
            builtin_path_ignores: file_cfg.scan.builtin_path_ignores.unwrap_or(true),
            path_ignores: file_cfg
                .scan
                .path_ignores
                .into_iter()
                .map(|pi| PathIgnoreRule {
                    paths: pi.paths,
                    rules: pi.rules,
                    reason: pi.reason,
                })
                .collect(),
            name_email_line,
            ..ScanConfig::default()
        };
        let engine = ScanEngine::new(rules.clone(), veripii_validators::default_validators())
            .with_all_rules_context(&rules);
        Ok(Self {
            engine,
            config,
            extract_containers,
        })
    }

    fn scan(&self, content: &[u8], name: &Path) -> Result<Scan, String> {
        let units =
            StdinSource::from_reader_with(content, name.to_path_buf(), self.extract_containers)
                .map_err(|e| format!("cannot read input: {e}"))?;
        let skipped = units
            .iter()
            .filter_map(|u| match u {
                ScanUnit::Skipped { location, reason } => {
                    Some((location.path.display().to_string(), reason.clone()))
                }
                _ => None,
            })
            .collect();
        let mut collect = Collect::default();
        let summary = self
            .engine
            .run(
                &Units(Mutex::new(Some(units))),
                &NoopVerifier,
                &NoProgress,
                &mut collect,
                &self.config,
            )
            .map_err(|_| "scan failed".to_string())?;
        if summary.scan_errors > 0 {
            return Err("scan failed".to_string());
        }
        Ok(Scan {
            found: collect.0,
            skipped,
        })
    }
}

enum FileCheck {
    Allow,
    /// Allowed, but the user should know it was not checked.
    Unchecked(String),
    Deny(String),
}

fn resolve(cwd: &Path, path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    cwd.join(path)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn check_file(scanner: &Scanner, cwd: &Path, path: &Path) -> Result<FileCheck, String> {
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
    let mut content = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut content))
        .map_err(|e| format!("cannot read '{}': {}", shown.display(), e.kind()))?;
    if !scanner.extract_containers && OPENED_MAGIC.iter().any(|m| content.starts_with(m)) {
        return deny(turned_off);
    }
    let scan = scanner.scan(&content, shown)?;
    if !scan.found.is_empty() {
        return Ok(FileCheck::Deny(format!(
            "veripii: '{}' contains personal or card data: {}",
            shown.display(),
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
fn mentioned_files(cwd: &Path, prompt: &str) -> Vec<PathBuf> {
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
    files.dedup();
    files
}

/// Every string and number: data can arrive unquoted, for example `{"card": 4532...}`.
fn collect_text(value: &Value, out: &mut Vec<String>) {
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
fn map_values(value: &Value, change: &mut dyn FnMut(&str) -> Option<String>) -> Value {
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

const HIDDEN: &str = "[veripii: hidden, this output could not be checked]";

/// Returns the replacement for a string, or `None` when it is clean.
fn redact(scanner: &Scanner, text: &str, name: &Path) -> Option<String> {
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

fn on_prompt(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Option<Value>, String> {
    let prompt = event["prompt"]
        .as_str()
        .ok_or("UserPromptSubmit event has no prompt")?;
    let scan = scanner.scan(prompt.as_bytes(), Path::new("<prompt>"))?;
    if !scan.found.is_empty() {
        return Ok(Some(block_prompt(&format!(
            "veripii: the prompt contains personal or card data: {}",
            scan.describe()
        ))));
    }
    let mut warnings = Vec::new();
    for file in mentioned_files(cwd, prompt) {
        match check_file(scanner, cwd, &file)? {
            FileCheck::Allow => {}
            FileCheck::Unchecked(why) => warnings.push(why),
            FileCheck::Deny(why) => return Ok(Some(block_prompt(&why))),
        }
    }
    Ok((!warnings.is_empty()).then(|| json!({"systemMessage": warnings.join("; ")})))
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
    let mut strings = Vec::new();
    collect_text(input, &mut strings);
    let scan = scanner.scan(strings.join("\n").as_bytes(), Path::new("<tool-input>"))?;
    Ok((!scan.found.is_empty()).then(|| {
        deny_tool(&format!(
            "veripii: the arguments contain personal or card data: {}",
            scan.describe()
        ))
    }))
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

fn emit(answer: &Value) -> i32 {
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{answer}").and_then(|()| out.flush()) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Handles one hook event from stdin. Exit code 2 makes Claude Code block the action.
pub fn run(explicit_config: Option<&Path>) -> i32 {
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
    let cwd = event["cwd"]
        .as_str()
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let answer = Scanner::new(&cwd, explicit_config).and_then(|scanner| match kind {
        "UserPromptSubmit" => on_prompt(&scanner, &cwd, &event),
        "PreToolUse" => on_pre_tool(&scanner, &cwd, &event),
        "PostToolUse" => Ok(on_post_tool(&scanner, &cwd, &event)),
        _ => Err("unsupported hook event".to_string()),
    });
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

fn our_hook(blocking: bool) -> Value {
    let mut hook = json!({
        "type": "command",
        "command": HOOK_COMMAND,
        "timeout": HOOK_TIMEOUT_SECONDS,
    });
    // Without this Claude Code lets the action through when the hook itself fails.
    if blocking {
        hook["onFailure"] = json!("block");
    }
    json!({"hooks": [hook]})
}

/// Adds the missing hook entries and returns what was added.
fn add_hooks(settings: &mut Value) -> Result<Map<String, Value>, String> {
    let root = settings
        .as_object_mut()
        .ok_or("settings must be a JSON object")?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("\"hooks\" must be a JSON object")?;
    let mut added = Map::new();
    for (event, blocking) in [
        ("UserPromptSubmit", true),
        ("PreToolUse", true),
        ("PostToolUse", false),
    ] {
        let list = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("\"hooks.{event}\" must be a JSON array"))?;
        let present = list.iter().any(|group| {
            group["hooks"]
                .as_array()
                .is_some_and(|hs| hs.iter().any(|h| h["command"] == HOOK_COMMAND))
        });
        if !present {
            let entry = our_hook(blocking);
            list.push(entry.clone());
            added.insert(event.to_string(), json!([entry]));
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

fn settings_path(user_scope: bool) -> Result<PathBuf, String> {
    if !user_scope {
        return Ok(PathBuf::from(".claude").join("settings.json"));
    }
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR") {
        return Ok(PathBuf::from(dir).join("settings.json"));
    }
    home_dir()
        .map(|h| h.join(".claude").join("settings.json"))
        .ok_or_else(|| "cannot find the home directory".to_string())
}

fn write_settings(path: &Path, settings: &Value) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("cannot write '{}': {e}", path.display());
    // Follow a symlinked settings file instead of replacing the link.
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(fail)?;
    }
    let tmp = target.with_extension(format!("json.veripii-{}", std::process::id()));
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, format!("{text}\n")).map_err(fail)?;
    if let Ok(metadata) = std::fs::metadata(&target) {
        std::fs::set_permissions(&tmp, metadata.permissions()).map_err(fail)?;
    }
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

fn try_install(user_scope: bool, yes: bool) -> Result<(), String> {
    let path = settings_path(user_scope)?;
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
    let added = add_hooks(&mut settings)?;
    if let Some(warning) = claude_version_warning() {
        eprintln!("{warning}");
    }
    if added.is_empty() {
        println!("veripii hooks are already in '{}'.", path.display());
        return Ok(());
    }
    let preview =
        serde_json::to_string_pretty(&json!({"hooks": added})).map_err(|e| e.to_string())?;
    println!(
        "These entries will be added to '{}':\n{preview}",
        path.display()
    );
    if !yes {
        print!("Apply? [y/N] ");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("nothing was changed".to_string());
        }
    }
    write_settings(&path, &settings)?;
    println!("Saved '{}'.", path.display());
    Ok(())
}

pub fn install(user_scope: bool, yes: bool) -> i32 {
    match try_install(user_scope, yes) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("veripii: {message}");
            2
        }
    }
}
