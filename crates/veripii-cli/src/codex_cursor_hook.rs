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
    Agent, FileCheck, HIDDEN, MAX_FILE_BYTES, UNOPENED_EXTENSIONS, check_file, check_prompt,
    check_tool_input, collect_text, emit, map_values, redact, resolve,
};
use crate::scanner::Scanner;

/// Files named in one shell command that are checked before it runs.
const MAX_COMMAND_FILES: usize = 20;

/// Handles one event and returns the exit code.
pub(crate) fn run(agent: Agent, scanner: &Scanner, cwd: &Path, kind: &str, event: &Value) -> i32 {
    let answer = match (agent, kind) {
        (Agent::Codex, "UserPromptSubmit") => codex_prompt(scanner, cwd, event),
        (Agent::Codex, "PreToolUse") => codex_pre_tool(scanner, event),
        (Agent::Codex, "PostToolUse") => codex_post_tool(scanner, cwd, event),
        (Agent::Cursor, "beforeSubmitPrompt") => cursor_prompt(scanner, cwd, event).map(Some),
        (Agent::Cursor, "beforeReadFile") => cursor_read(scanner, cwd, event).map(Some),
        (Agent::Cursor, "preToolUse") => cursor_pre_tool(scanner, cwd, event).map(Some),
        (Agent::Cursor, "postToolUse") => Ok(cursor_post_tool(scanner, event)),
        _ => Err("unsupported hook event".to_string()),
    };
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
    let mut changed = false;
    map_values(response, &mut |text| {
        let replaced = redact(scanner, text, &name);
        changed |= replaced.is_some();
        replaced
    });
    if !changed {
        return Ok(None);
    }
    let mut strings = Vec::new();
    collect_text(response, &mut strings);
    let scan = scanner.scan(strings.join("\n").as_bytes(), &name)?;
    let why = if scan.found.is_empty() {
        "it could not be checked".to_string()
    } else {
        format!("it contains personal or card data: {}", scan.describe())
    };
    Ok(Some(json!({
        "decision": "block",
        "reason": format!("veripii: the output was hidden because {why}"),
    })))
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
                "veripii: '{}' contains personal or card data: {}",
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
            command_files(cwd, &dir, input["command"].as_str().unwrap_or_default())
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

/// Words of a shell command that name readable files of the project.
/// Commands name files for many reasons (`rm`, `gzip`), so files that
/// could not be read anyway are left out instead of blocking the command.
fn command_files(root: &Path, dir: &Path, command: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let words = command.split(|c: char| {
        c.is_whitespace() || matches!(c, '|' | ';' | '&' | '<' | '>' | '(' | ')' | '`' | '=')
    });
    for word in words {
        let word = word.trim_matches(|c| c == '"' || c == '\'');
        if word.is_empty() || word.starts_with('-') {
            continue;
        }
        let path = resolve(dir, word);
        let readable =
            std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE_BYTES);
        let unopened = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .is_some_and(|e| UNOPENED_EXTENSIONS.contains(&e.as_str()));
        let inside = std::fs::canonicalize(&path)
            .ok()
            .zip(std::fs::canonicalize(root).ok())
            .is_some_and(|(p, r)| p.starts_with(r));
        if readable && !unopened && inside && !files.contains(&path) {
            files.push(path);
            if files.len() == MAX_COMMAND_FILES {
                break;
            }
        }
    }
    files
}

/// Only the output of MCP tools can be replaced in Cursor. The answer is
/// given for every tool: the documentation does not show how MCP tools
/// are named, and Cursor ignores the field for its own tools.
fn cursor_post_tool(scanner: &Scanner, event: &Value) -> Option<Value> {
    let output = event.get("tool_output")?;
    // The output comes as JSON in a string; it goes back the same way.
    let parsed = output
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let name = Path::new("<tool-output>");
    let mut change = |text: &str| redact(scanner, text, name);
    let replaced = match &parsed {
        Some(value) => {
            let new = map_values(value, &mut change);
            (new != *value).then(|| json!(new.to_string()))
        }
        None => {
            let new = map_values(output, &mut change);
            (new != *output).then_some(new)
        }
    };
    replaced.map(|new| json!({"updated_mcp_tool_output": new}))
}
