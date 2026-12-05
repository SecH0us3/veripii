//! `veripii mcp install`: adds the MCP server to the configuration of
//! Claude Desktop, Cursor or Codex. Like `veripii hook install`, it shows
//! the change, asks, keeps everything else and writes in one step.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::agent_hook::{confirm, home_dir, write_file};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Client {
    ClaudeDesktop,
    Cursor,
    Codex,
}

/// `user_scope` is `None` when no scope was given.
pub fn install(client: Client, user_scope: Option<bool>, roots: &[PathBuf], yes: bool) -> i32 {
    match try_install(client, user_scope, roots, yes) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("veripii: {message}");
            2
        }
    }
}

fn try_install(
    client: Client,
    user_scope: Option<bool>,
    roots: &[PathBuf],
    yes: bool,
) -> Result<(), String> {
    let user_scope = match (client, user_scope) {
        (Client::ClaudeDesktop, Some(false)) => {
            return Err("Claude Desktop has only user settings; leave out --scope".to_string());
        }
        (Client::ClaudeDesktop, _) => true,
        (_, scope) => scope.unwrap_or(false),
    };
    if client == Client::ClaudeDesktop && roots.is_empty() {
        return Err(
            "Claude Desktop starts servers in the root of the disk: name the folders \
                    to check with --root DIR (repeatable)"
                .to_string(),
        );
    }
    let mut args = vec!["mcp".to_string()];
    if !roots.is_empty() {
        args.push("--root".to_string());
        for root in roots {
            args.push(folder(root)?);
        }
    }
    // A project file is shared: it names the command. A user file names
    // this machine's binary, because apps started outside a shell may not
    // see the shell's PATH.
    let command = if user_scope {
        absolute_command()?.to_string_lossy().into_owned()
    } else {
        "veripii".to_string()
    };
    let path = config_path(client, user_scope)?;
    match client {
        Client::ClaudeDesktop | Client::Cursor => add_to_json(&path, &command, &args, yes)?,
        Client::Codex => add_to_toml(&path, &command, &args, yes)?,
    }
    match client {
        Client::ClaudeDesktop => {
            println!("Quit Claude Desktop completely and open it again to load the server.")
        }
        Client::Cursor => println!("Cursor may ask you to turn the server on in its settings."),
        Client::Codex => {}
    }
    Ok(())
}

fn folder(root: &Path) -> Result<String, String> {
    let real = root
        .canonicalize()
        .map_err(|e| format!("cannot open folder '{}': {}", root.display(), e.kind()))?;
    if !real.is_dir() {
        return Err(format!("'{}' is not a folder", root.display()));
    }
    Ok(plain(&real).to_string_lossy().into_owned())
}

/// The running veripii. A link to it on PATH is preferred, such as
/// `/opt/homebrew/bin/veripii`, which still works after an upgrade moves
/// the file it points to.
pub(crate) fn absolute_command() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find veripii itself: {e}"))?;
    let real = exe.canonicalize().unwrap_or(exe);
    if let (Some(name), Some(path)) = (real.file_name(), std::env::var_os("PATH")) {
        for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
            let candidate = dir.join(name);
            if candidate.canonicalize().is_ok_and(|c| c == real) {
                return Ok(plain(&candidate));
            }
        }
    }
    Ok(plain(&real))
}

fn config_path(client: Client, user_scope: bool) -> Result<PathBuf, String> {
    let home = || home_dir().ok_or_else(|| "cannot find the home directory".to_string());
    let env_dir = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    Ok(match (client, user_scope) {
        (Client::ClaudeDesktop, _) => {
            let dir = if cfg!(target_os = "macos") {
                home()?.join("Library").join("Application Support")
            } else if cfg!(windows) {
                env_dir("APPDATA").ok_or("APPDATA is not set")?
            } else {
                // Claude Desktop has no Linux release; community builds use this.
                match env_dir("XDG_CONFIG_HOME") {
                    Some(dir) => dir,
                    None => home()?.join(".config"),
                }
            };
            dir.join("Claude").join("claude_desktop_config.json")
        }
        (Client::Cursor, false) => PathBuf::from(".cursor").join("mcp.json"),
        (Client::Cursor, true) => home()?.join(".cursor").join("mcp.json"),
        (Client::Codex, false) => PathBuf::from(".codex").join("config.toml"),
        (Client::Codex, true) => match env_dir("CODEX_HOME") {
            Some(dir) => dir.join("config.toml"),
            None => home()?.join(".codex").join("config.toml"),
        },
    })
}

fn read_existing(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read '{}': {e}", path.display())),
    }
}

/// `mcpServers.veripii` in a JSON file, as Claude Desktop and Cursor use.
fn add_to_json(path: &Path, command: &str, args: &[String], yes: bool) -> Result<(), String> {
    let mut config: Value = match read_existing(path)? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| {
            format!(
                "'{}' is not valid JSON, not touching it: {e}",
                path.display()
            )
        })?,
        None => json!({}),
    };
    let servers = config
        .as_object_mut()
        .ok_or("the configuration must be a JSON object")?
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("\"mcpServers\" must be a JSON object")?;
    let entry = json!({"command": command, "args": args});
    let replacing = match servers.get("veripii") {
        Some(old) if *old == entry => {
            println!("The veripii server is already in '{}'.", path.display());
            return Ok(());
        }
        Some(_) => true,
        None => false,
    };
    servers.insert("veripii".to_string(), entry.clone());
    let preview = serde_json::to_string_pretty(&json!({"mcpServers": {"veripii": entry}}))
        .map_err(|e| e.to_string())?;
    let verb = if replacing {
        "replace the veripii server in"
    } else {
        "be added to"
    };
    println!("This will {verb} '{}':\n{preview}", path.display());
    confirm(yes)?;
    let text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    write_file(path, &format!("{text}\n"))?;
    println!("Saved '{}'.", path.display());
    Ok(())
}

/// `[mcp_servers.veripii]` at the end of Codex's TOML file, so that the
/// comments and order of the rest stay as they are.
fn add_to_toml(path: &Path, command: &str, args: &[String], yes: bool) -> Result<(), String> {
    let old = read_existing(path)?.unwrap_or_default();
    let table: toml::Table = old.parse().map_err(|e| {
        format!(
            "'{}' is not valid TOML, not touching it: {e}",
            path.display()
        )
    })?;
    if table
        .get("mcp_servers")
        .and_then(|s| s.get("veripii"))
        .is_some()
    {
        println!(
            "'{}' already has [mcp_servers.veripii]; edit it there to change it.",
            path.display()
        );
        return Ok(());
    }
    // A JSON string is a valid TOML basic string.
    let quote = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let list: Vec<String> = args.iter().map(|a| quote(a)).collect();
    let block = format!(
        "[mcp_servers.veripii]\ncommand = {}\nargs = [{}]\n",
        quote(command),
        list.join(", ")
    );
    let mut new = old.clone();
    if !new.is_empty() {
        if !new.ends_with('\n') {
            new.push('\n');
        }
        new.push('\n');
    }
    new.push_str(&block);
    new.parse::<toml::Table>().map_err(|e| {
        format!(
            "the server cannot be added to '{}' without breaking it, add it by hand: {e}",
            path.display()
        )
    })?;
    println!("This will be added to '{}':\n{block}", path.display());
    confirm(yes)?;
    write_file(path, &new)?;
    println!("Saved '{}'.", path.display());
    Ok(())
}

/// A canonical Windows path without its `\\?\` prefix, as people and other
/// programs write it: `\\?\C:\x` is `C:\x`, `\\?\UNC\host\share` is
/// `\\host\share`. Other paths are returned as they are.
pub(crate) fn plain(path: &Path) -> PathBuf {
    if !cfg!(windows) {
        return path.to_path_buf();
    }
    PathBuf::from(plain_text(&path.to_string_lossy()))
}

fn plain_text(path: &str) -> String {
    let Some(rest) = path.strip_prefix(r"\\?\") else {
        return path.to_string();
    };
    if let Some(share) = rest.strip_prefix(r"UNC\") {
        return format!(r"\\{share}");
    }
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return rest.to_string();
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::plain_text;

    #[test]
    fn windows_verbatim_prefixes_are_dropped() {
        assert_eq!(
            plain_text(r"\\?\C:\Users\a\bin\veripii.exe"),
            r"C:\Users\a\bin\veripii.exe"
        );
        assert_eq!(plain_text(r"\\?\UNC\host\share\docs"), r"\\host\share\docs");
        assert_eq!(plain_text(r"C:\plain"), r"C:\plain");
        assert_eq!(plain_text("/usr/bin/veripii"), "/usr/bin/veripii");
        // Device paths have no plain form.
        assert_eq!(plain_text(r"\\?\Volume{1234}\x"), r"\\?\Volume{1234}\x");
    }
}
