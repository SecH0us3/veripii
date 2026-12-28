//! Hook answers for Codex and Cursor. The checks are those of the Claude
//! Code hook (`agent_hook.rs`); only the events and answers differ.
//!
//! Each answer holds only fields the agent documents: Codex lets an action
//! through when a hook answers with a field it does not know. Nothing
//! written here may contain a matched value.
//!
//! Written from the documentation of both agents as of 2026-12-05 and not
//! yet run against them.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::agent_hook::{
    Agent, FileCheck, HIDDEN, MAX_FILE_BYTES, READ_REDACTED_HINT, UNOPENED_EXTENSIONS, check_file,
    check_prompt, check_tool_input, collect_text, emit, map_values, redact, resolve,
};
use crate::scanner::Scanner;

/// Files named in one shell command that are checked before it runs.
const MAX_COMMAND_FILES: usize = 20;

/// Handles one event and returns the exit code.
pub(crate) fn run(
    agent: Agent,
    scanner: Result<Scanner, String>,
    cwd: &Path,
    kind: &str,
    event: &Value,
) -> i32 {
    let answer = scanner.and_then(|scanner| match (agent, kind) {
        (Agent::Codex, "UserPromptSubmit") => codex_prompt(&scanner, cwd, event),
        (Agent::Codex, "PreToolUse") => codex_pre_tool(&scanner, event),
        (Agent::Codex, "PostToolUse") => codex_post_tool(&scanner, cwd, event),
        (Agent::Cursor, "beforeSubmitPrompt") => cursor_prompt(&scanner, cwd, event).map(Some),
        (Agent::Cursor, "beforeReadFile") => cursor_read(&scanner, cwd, event).map(Some),
        (Agent::Cursor, "preToolUse") => cursor_pre_tool(&scanner, cwd, event).map(Some),
        (Agent::Cursor, "postToolUse") => Ok(cursor_post_tool(&scanner, event)),
        _ => Err("unsupported hook event".to_string()),
    });
    match answer {
        Ok(Some(answer)) => emit(&answer),
        Ok(None) => 0,
        // The tool has already run: its output is replaced instead.
        Err(_) if agent == Agent::Codex && kind == "PostToolUse" => emit(&json!({
            "decision": "block",
            "reason": "veripii: this output was hidden because it could not be checked",
        })),
        Err(_) if agent == Agent::Cursor && kind == "postToolUse" => {
            emit(&json!({"updated_mcp_tool_output": HIDDEN}))
        }
        // Exit code 2 blocks the action for both agents.
        Err(message) => {
            eprintln!("veripii: {message}");
            2
        }
    }
}

fn codex_prompt(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Option<Value>, String> {
    let prompt = event["prompt"]
        .as_str()
        .ok_or("UserPromptSubmit event has no prompt")?;
    // Codex adds plain output to the model's context, so warnings about
    // files that were not checked are not printed.
    Ok(check_prompt(scanner, cwd, prompt, &[])?
        .err()
        .map(|why| json!({"decision": "block", "reason": why})))
}

fn codex_pre_tool(scanner: &Scanner, event: &Value) -> Result<Option<Value>, String> {
    Ok(check_tool_input(scanner, &event["tool_input"])?.map(|why| {
        json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": why,
        }})
    }))
}

/// Codex cannot hide some lines of an output, only replace all of it.
fn codex_post_tool(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Option<Value>, String> {
    let Some(response) = event.get("tool_response") else {
        return Ok(None);
    };
    let name = output_name(cwd, event);
    let mut strings = Vec::new();
    collect_text(response, &mut strings);
    if strings.is_empty() {
        return Ok(None);
    }
    let block_for = |scan: &crate::scanner::Scan| -> Option<Value> {
        if scan.found.is_empty() && scan.skipped.is_empty() {
            return None;
        }
        let why = if scan.found.is_empty() {
            "it could not be checked".to_string()
        } else {
            format!("it contains personal or card data: {}", scan.describe())
        };
        Some(json!({
            "decision": "block",
            "reason": format!("veripii: the output was hidden because {why}"),
        }))
    };
    // Scan each string on its own so CSV header and file magic detection apply per field.
    for text in &strings {
        if text.is_empty() {
            continue;
        }
        let scan = scanner.scan(text.as_bytes(), &name)?;
        if let Some(answer) = block_for(&scan) {
            return Ok(Some(answer));
        }
    }
    if strings.len() > 1 {
        let joined = strings.join("\n");
        let scan = scanner.scan(joined.as_bytes(), &name)?;
        if let Some(answer) = block_for(&scan) {
            return Ok(Some(answer));
        }
    }
    Ok(None)
}

/// A file name for output read from a file, so table rules apply.
fn output_name(cwd: &Path, event: &Value) -> PathBuf {
    event["tool_input"]["file_path"]
        .as_str()
        .map(|p| {
            let path = resolve(cwd, p);
            path.strip_prefix(cwd).unwrap_or(&path).to_path_buf()
        })
        .unwrap_or_else(|| PathBuf::from("<tool-output>"))
}

fn cursor_prompt(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Value, String> {
    let prompt = event["prompt"]
        .as_str()
        .ok_or("beforeSubmitPrompt event has no prompt")?;
    let attached: Vec<PathBuf> = event["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["file_path"].as_str().or_else(|| a["path"].as_str()))
        .map(|p| resolve(cwd, p))
        .collect();
    Ok(match check_prompt(scanner, cwd, prompt, &attached)? {
        Err(why) => json!({"continue": false, "user_message": why}),
        Ok(_) => json!({"continue": true}),
    })
}

fn cursor_read(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Value, String> {
    let path = event["file_path"]
        .as_str()
        .ok_or("beforeReadFile event has no file_path")?;
    let file = resolve(cwd, path);
    // The file on disk first: documents and archives are opened there.
    if let FileCheck::Deny(why) = check_file(scanner, cwd, &file)? {
        return Ok(cursor_deny(&why, false));
    }
    if let Some(content) = event["content"].as_str() {
        let shown = file.strip_prefix(cwd).unwrap_or(&file);
        let scan = scanner.scan(content.as_bytes(), shown)?;
        if !scan.found.is_empty() {
            let why = format!(
                "veripii: '{}' contains personal or card data: {}. {READ_REDACTED_HINT}",
                shown.display(),
                scan.describe()
            );
            return Ok(cursor_deny(&why, false));
        }
    }
    Ok(json!({"permission": "allow"}))
}

fn cursor_pre_tool(scanner: &Scanner, cwd: &Path, event: &Value) -> Result<Value, String> {
    let tool = event["tool_name"].as_str().unwrap_or_default();
    let input = &event["tool_input"];
    if let Some(why) = check_tool_input(scanner, input)? {
        return Ok(cursor_deny(&why, true));
    }
    let files: Vec<PathBuf> = match tool {
        "Read" => input["file_path"]
            .as_str()
            .map(|p| resolve(cwd, p))
            .into_iter()
            .collect(),
        // Cursor cannot hide the output of a command, so the files it
        // names are checked before it runs.
        "Shell" => {
            let dir = input["working_directory"]
                .as_str()
                .map(|d| resolve(cwd, d))
                .unwrap_or_else(|| cwd.to_path_buf());
            match command_files(cwd, &dir, input["command"].as_str().unwrap_or_default()) {
                Ok(files) => files,
                Err(why) => return Ok(cursor_deny(&why, true)),
            }
        }
        _ => Vec::new(),
    };
    for file in files {
        if let FileCheck::Deny(why) = check_file(scanner, cwd, &file)? {
            return Ok(cursor_deny(&why, true));
        }
    }
    Ok(json!({"permission": "allow"}))
}

fn cursor_deny(why: &str, to_agent: bool) -> Value {
    let mut answer = json!({"permission": "deny", "user_message": why});
    if to_agent {
        answer["agent_message"] = json!(why);
    }
    answer
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    Single,
    Double,
    AnsiC,
}

fn decode_ansi_c_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    let Some(esc) = chars.next() else {
        out.push('\\');
        return;
    };
    match esc {
        '\'' => out.push('\''),
        '"' => out.push('"'),
        '\\' => out.push('\\'),
        'a' => out.push('\x07'),
        'b' => out.push('\x08'),
        'e' | 'E' => out.push('\x1b'),
        'f' => out.push('\x0c'),
        'n' => out.push('\n'),
        'r' => out.push('\r'),
        't' => out.push('\t'),
        'v' => out.push('\x0b'),
        'x' | 'u' | 'U' => {
            let max_digits = match esc {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            let mut val = 0u32;
            let mut count = 0;
            while count < max_digits {
                let Some(&c) = chars.peek() else { break };
                let Some(d) = c.to_digit(16) else { break };
                val = (val << 4) | d;
                chars.next();
                count += 1;
            }
            if count > 0 {
                if let Some(decoded) = char::from_u32(val) {
                    out.push(decoded);
                }
            } else {
                out.push('\\');
                out.push(esc);
            }
        }
        '0'..='7' => {
            let mut val = esc as u32 - '0' as u32;
            for _ in 0..2 {
                let Some(&c) = chars.peek() else { break };
                if ('0'..='7').contains(&c) {
                    val = (val << 3) | (c as u32 - '0' as u32);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(char::from((val & 0xff) as u8));
        }
        other => {
            out.push('\\');
            out.push(other);
        }
    }
}

/// Splits a shell command line into words while preserving single-, double-,
/// and ANSI-C (`$'...'`) quoted segments and backslash escapes outside single quotes.
fn split_quoted_words(command: &str) -> Vec<(String, bool)> {
    let mut words = Vec::new();
    for line in command.lines() {
        let mut current = String::new();
        let mut was_quoted = false;
        let mut quote: Option<Quote> = None;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if let Some(q) = quote {
                match q {
                    Quote::Double if ch == '\\' => match chars.next() {
                        // POSIX double-quote escapes: only `"`, `\`, `$`, `` ` ``, or newline.
                        // Keep `\` before other chars (e.g. Windows paths `"data\my file.csv"`
                        // and nested `bash -c "cat my\ customers.txt"`).
                        Some(escaped @ ('"' | '\\' | '$' | '`' | '\n')) => current.push(escaped),
                        Some(other) => {
                            current.push('\\');
                            current.push(other);
                        }
                        None => current.push('\\'),
                    },
                    Quote::Double if ch == '"' => quote = None,
                    Quote::Single if ch == '\'' => quote = None,
                    Quote::AnsiC if ch == '\\' => decode_ansi_c_escape(&mut chars, &mut current),
                    Quote::AnsiC if ch == '\'' => quote = None,
                    _ => current.push(ch),
                }
                continue;
            }
            match ch {
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    }
                }
                '$' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    quote = Some(Quote::AnsiC);
                    was_quoted = true;
                }
                '"' => {
                    quote = Some(Quote::Double);
                    was_quoted = true;
                }
                '\'' => {
                    quote = Some(Quote::Single);
                    was_quoted = true;
                }
                c if c.is_whitespace()
                    || matches!(c, '|' | ';' | '&' | '<' | '>' | '(' | ')' | '`' | '=') =>
                {
                    if !current.is_empty() {
                        words.push((std::mem::take(&mut current), was_quoted));
                        was_quoted = false;
                    }
                }
                c => current.push(c),
            }
        }
        if !current.is_empty() {
            words.push((current, was_quoted));
        }
    }
    words
}

/// Words of a shell command that name readable files of the project.
/// Commands name files for many reasons (`rm`, `gzip`), so files that
/// could not be read anyway are left out instead of blocking the command.
/// Returns `Err` if more than `MAX_COMMAND_FILES` readable project files are named.
fn command_files(root: &Path, dir: &Path, command: &str) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let canonical_root = std::fs::canonicalize(root).ok();
    // Union of delimiter-based and quote/escape-aware splits (including one
    // level of re-splitting inside quoted strings such as `bash -c "cat 'a b'"`).
    let mut candidates: Vec<String> = command
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '|' | ';' | '&' | '<' | '>' | '(' | ')' | '`' | '=')
        })
        .map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string())
        .collect();
    for (word, was_quoted) in split_quoted_words(command) {
        if was_quoted {
            for (inner, _) in split_quoted_words(&word) {
                candidates.push(inner);
            }
        }
        candidates.push(word);
    }
    for word in candidates {
        if word.is_empty() || word.starts_with('-') {
            continue;
        }
        let path = resolve(dir, &word);
        let readable =
            std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE_BYTES);
        let unopened = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .is_some_and(|e| UNOPENED_EXTENSIONS.contains(&e.as_str()));
        let inside = canonical_root
            .as_ref()
            .zip(std::fs::canonicalize(&path).ok())
            .is_some_and(|(r, p)| p.starts_with(r));
        if readable && !unopened && inside && !files.contains(&path) {
            if files.len() == MAX_COMMAND_FILES {
                return Err(format!(
                    "veripii: the command names too many files to check (over {MAX_COMMAND_FILES})"
                ));
            }
            files.push(path);
        }
    }
    Ok(files)
}

/// Only the output of MCP tools can be replaced in Cursor. The answer is
/// given for every tool: Cursor names MCP tools `MCP:<tool>` in its cloud
/// agents but does not say so for local ones, and it ignores the field
/// for its own tools.
fn cursor_post_tool(scanner: &Scanner, event: &Value) -> Option<Value> {
    let output = event.get("tool_output")?;
    // The output comes as JSON in a string, but the documented answer is
    // a JSON object, so the parsed output goes back. Plain text that reads
    // as a JSON number stays text, so that only the matched lines change.
    let parsed = output
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| v.is_object() || v.is_array());
    let original = parsed.as_ref().unwrap_or(output);
    let name = Path::new("<tool-output>");
    let new = map_values(original, &mut |text| redact(scanner, text, name));
    (new != *original).then(|| json!({"updated_mcp_tool_output": new}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_files_handles_quoted_spaces_nested_shells_and_apostrophes() {
        let dir = tempfile::tempdir().unwrap();
        let spaced = dir.path().join("my customers.csv");
        let plain = dir.path().join("secret.csv");
        std::fs::write(&spaced, "a\n").unwrap();
        std::fs::write(&plain, "b\n").unwrap();

        let got_spaced =
            command_files(dir.path(), dir.path(), r#"cat "my customers.csv""#).unwrap();
        assert!(got_spaced.contains(&spaced), "{got_spaced:?}");

        let got_escaped = command_files(dir.path(), dir.path(), r"cat my\ customers.csv").unwrap();
        assert!(got_escaped.contains(&spaced), "{got_escaped:?}");

        let got_nested = command_files(
            dir.path(),
            dir.path(),
            r#"bash -c "cat 'my customers.csv'""#,
        )
        .unwrap();
        assert!(got_nested.contains(&spaced), "{got_nested:?}");

        let got_nested_escaped =
            command_files(dir.path(), dir.path(), r#"bash -c "cat my\ customers.csv""#).unwrap();
        assert!(
            got_nested_escaped.contains(&spaced),
            "{got_nested_escaped:?}"
        );

        // Double-quoted Windows path separator must not be eaten by backslash escaping.
        let win_words = split_quoted_words(r#"type "data\my customers.csv""#);
        assert!(
            win_words.iter().any(|(w, _)| w == r"data\my customers.csv"),
            "{win_words:?}"
        );

        let got_bash =
            command_files(dir.path(), dir.path(), r#"bash -c "cat secret.csv""#).unwrap();
        assert!(got_bash.contains(&plain), "{got_bash:?}");

        let got_comment = command_files(dir.path(), dir.path(), "# don't\ncat secret.csv").unwrap();
        assert!(got_comment.contains(&plain), "{got_comment:?}");

        // More than MAX_COMMAND_FILES readable files must fail closed rather than allow unchecked.
        let mut cmd = String::from("cat");
        for i in 0..=MAX_COMMAND_FILES {
            let name = format!("f{i}.txt");
            std::fs::write(dir.path().join(&name), "ok\n").unwrap();
            cmd.push(' ');
            cmd.push_str(&name);
        }
        assert!(command_files(dir.path(), dir.path(), &cmd).is_err());
    }

    #[test]
    fn command_files_handles_ansi_c_quoting() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("my customers.txt");
        std::fs::write(&file, "alice@example.com\n").unwrap();

        for cmd in [
            "cat $'my customers.txt'",
            r"cat $'my\x20customers.txt'",
            r#"bash -c "cat \$'my customers.txt'""#,
        ] {
            let files = command_files(dir.path(), dir.path(), cmd).unwrap();
            assert!(
                files.iter().any(|p| p == &file),
                "expected {file:?} from `{cmd}`, got {files:?}"
            );
        }
    }

    #[test]
    fn codex_post_tool_preserves_per_field_csv_header_detection() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        // A multi-field response where a metadata string precedes a CSV table field.
        // Without per-field scanning, "ok\n" becomes line 1 and breaks CSV header detection.
        let event = json!({
            "tool_input": {"file_path": "users.csv"},
            "tool_response": {
                "a_status": "ok",
                "b_content": "username,income,marital_status,ethnicity,employer\nu1,90000,married,x,Acme\nu2,80000,single,y,Beta\nu3,70000,single,z,Gamma\n"
            }
        });
        let answer = codex_post_tool(&scanner, dir.path(), &event)
            .unwrap()
            .expect("CSV header in second field must trigger block");
        assert_eq!(answer["decision"], "block");
    }

    #[test]
    fn scanner_error_on_post_tool_returns_zero_with_replacement_for_codex_and_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let event = json!({"tool_response": "secret"});
        assert_eq!(
            run(
                Agent::Codex,
                Err("bad config".to_string()),
                dir.path(),
                "PostToolUse",
                &event
            ),
            0
        );
        assert_eq!(
            run(
                Agent::Cursor,
                Err("bad config".to_string()),
                dir.path(),
                "postToolUse",
                &event
            ),
            0
        );
        assert_eq!(
            run(
                Agent::Codex,
                Err("bad config".to_string()),
                dir.path(),
                "PreToolUse",
                &event
            ),
            2
        );
    }

    #[test]
    fn cursor_read_deny_includes_read_redacted_hint() {
        let pan = format!("{}{}", "45320151", "12830366");
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let event = json!({
            "file_path": "notes.txt",
            "content": format!("card: {pan}\n")
        });
        let answer = cursor_read(&scanner, dir.path(), &event).unwrap();
        assert_eq!(answer["permission"], "deny");
        let msg = answer["user_message"].as_str().unwrap();
        assert!(msg.contains(READ_REDACTED_HINT), "missing hint in: {msg}");
        assert!(!msg.contains(&pan));
    }
}
