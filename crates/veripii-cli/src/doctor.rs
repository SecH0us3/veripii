//! `veripii doctor`: read-only local environment and configuration diagnostics.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use veripii_sources::{OcrBackendStatus, ocr_backend_status};

use crate::commands::{
    load_effective_rules_exact, resolve_config_relative_path, resolve_effective_config_path,
};
use crate::global_config::{GlobalConfigStatus, inspect_global_config};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigStatus {
    NotFound,
    Valid {
        path: PathBuf,
        rule_count: usize,
        baseline: Option<BaselineStatus>,
    },
    Invalid {
        path: PathBuf,
        error: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BaselineStatus {
    Valid { path: PathBuf, entries: usize },
    Invalid { path: PathBuf, error: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitStatus {
    available: bool,
    version: Option<String>,
    in_repo: bool,
    pre_push_hook: HookState,
    pre_commit_hook: HookState,
    pre_commit_config: HookState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookState {
    ConfiguredVeripii,
    PresentOther,
    Absent,
}

impl HookState {
    fn as_str(self) -> &'static str {
        match self {
            HookState::ConfiguredVeripii => "configured",
            HookState::PresentOther => "present",
            HookState::Absent => "absent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentEntry {
    name: &'static str,
    kind: &'static str,
    scope: &'static str,
    state: HookState,
}

pub(crate) fn run(explicit_config: Option<&Path>, json_out: bool) -> i32 {
    let version = env!("CARGO_PKG_VERSION");
    let build_flavor = if cfg!(feature = "net") {
        "veripii-net"
    } else {
        "veripii (offline)"
    };
    let pdf_support = cfg!(feature = "pdf");
    let config_status = check_config(explicit_config);
    let global_config_status = inspect_global_config();
    let git_status = check_git();
    let ocr_status = ocr_backend_status();
    let agents = check_agent_integrations();

    let healthy = !matches!(config_status, ConfigStatus::Invalid { .. })
        && !matches!(global_config_status, GlobalConfigStatus::Invalid { .. });

    if json_out {
        let payload = build_json(
            healthy,
            version,
            build_flavor,
            pdf_support,
            &config_status,
            &global_config_status,
            &git_status,
            &ocr_status,
            &agents,
        );
        match serde_json::to_string_pretty(&payload) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("doctor json error: {e}");
                return 2;
            }
        }
    } else {
        print_human(
            healthy,
            version,
            build_flavor,
            pdf_support,
            &config_status,
            &global_config_status,
            &git_status,
            &ocr_status,
            &agents,
        );
    }

    if healthy { 0 } else { 2 }
}

fn check_config(explicit_config: Option<&Path>) -> ConfigStatus {
    let resolved = resolve_effective_config_path(explicit_config);
    let Some(path) = resolved else {
        return ConfigStatus::NotFound;
    };

    let (cfg, _cats, rules) = match load_effective_rules_exact(Some(&path)) {
        Ok(res) => res,
        Err(error) => return ConfigStatus::Invalid { path, error },
    };

    let baseline = cfg.scan.baseline.as_ref().map(|raw| {
        let baseline_path = resolve_config_relative_path(Some(&path), raw);
        match veripii_core::BaselineFile::load(&baseline_path) {
            Ok(bf) => BaselineStatus::Valid {
                path: baseline_path,
                entries: bf.entries.len(),
            },
            Err(err) => BaselineStatus::Invalid {
                path: baseline_path,
                error: err.to_string(),
            },
        }
    });

    if let Some(BaselineStatus::Invalid { ref error, .. }) = baseline {
        return ConfigStatus::Invalid {
            path,
            error: format!("invalid baseline: {error}"),
        };
    }

    ConfigStatus::Valid {
        path,
        rule_count: rules.len(),
        baseline,
    }
}

fn run_git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn check_git() -> GitStatus {
    let Some(version) = run_git(&["--version"]) else {
        return GitStatus {
            available: false,
            version: None,
            in_repo: false,
            pre_push_hook: HookState::Absent,
            pre_commit_hook: HookState::Absent,
            pre_commit_config: HookState::Absent,
        };
    };

    let toplevel = run_git(&["rev-parse", "--show-toplevel"]);
    let in_repo = toplevel.is_some();
    if !in_repo {
        return GitStatus {
            available: true,
            version: Some(version),
            in_repo: false,
            pre_push_hook: HookState::Absent,
            pre_commit_hook: HookState::Absent,
            pre_commit_config: HookState::Absent,
        };
    }

    let pre_push_hook = run_git(&["rev-parse", "--git-path", "hooks/pre-push"])
        .map(|p| inspect_git_hook_for_veripii(Path::new(&p)))
        .unwrap_or(HookState::Absent);
    let pre_commit_hook = run_git(&["rev-parse", "--git-path", "hooks/pre-commit"])
        .map(|p| inspect_git_hook_for_veripii(Path::new(&p)))
        .unwrap_or(HookState::Absent);
    let pre_commit_config = toplevel
        .map(|root| inspect_file_for_veripii(&PathBuf::from(root).join(".pre-commit-config.yaml")))
        .unwrap_or(HookState::Absent);

    GitStatus {
        available: true,
        version: Some(version),
        in_repo: true,
        pre_push_hook,
        pre_commit_hook,
        pre_commit_config,
    }
}

fn inspect_file_for_veripii(path: &Path) -> HookState {
    inspect_file_with_exec_check(path, false)
}

fn inspect_git_hook_for_veripii(path: &Path) -> HookState {
    inspect_file_with_exec_check(path, true)
}

fn inspect_file_with_exec_check(path: &Path, is_git_hook: bool) -> HookState {
    let Ok(meta) = std::fs::metadata(path) else {
        return HookState::Absent;
    };
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return HookState::PresentOther;
    }
    if is_git_hook && !is_executable(&meta) {
        return HookState::PresentOther;
    }
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let configured = if is_git_hook {
                text.lines().any(line_invokes_veripii_command)
            } else {
                text.lines().any(line_has_active_veripii)
            };
            if configured {
                HookState::ConfiguredVeripii
            } else {
                HookState::PresentOther
            }
        }
        Err(_) => HookState::PresentOther,
    }
}

fn is_executable(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn line_has_active_veripii(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return false;
    }
    strip_hash_comment(trimmed).contains("veripii")
}

fn line_invokes_veripii_command(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return false;
    }
    let code = strip_hash_comment(trimmed);
    split_shell_segments(code)
        .into_iter()
        .any(segment_invokes_veripii)
}

fn split_shell_segments(code: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if !in_single => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b';' | b'|' | b'&' | b'(' | b')' | b'{' | b'}' if !in_single && !in_double => {
                segments.push(&code[start..i]);
                if (b == b'|' || b == b'&') && bytes.get(i + 1) == Some(&b) {
                    i += 1;
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    segments.push(&code[start..]);
    segments
}

fn segment_invokes_veripii(segment: &str) -> bool {
    for tok in shell_words(segment) {
        if matches!(
            tok.as_str(),
            "exec" | "env" | "then" | "do" | "else" | "elif" | "if" | "!"
        ) || is_env_assignment(&tok)
        {
            continue;
        }
        return is_veripii_binary(&tok);
    }
    false
}

fn shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in segment.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            in_token = true;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                in_token = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                in_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                in_token = true;
            }
            c if c.is_ascii_whitespace() && !in_single && !in_double => {
                if in_token {
                    words.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if in_token {
        words.push(current);
    }
    words
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn is_veripii_binary(tok: &str) -> bool {
    const NAMES: &[&str] = &["veripii", "veripii.exe", "veripii-net", "veripii-net.exe"];
    let file_name = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    NAMES.contains(&file_name)
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if !in_single => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';') =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn check_agent_integrations() -> Vec<AgentEntry> {
    let home = home_dir();
    let claude_user = env_dir("CLAUDE_CONFIG_DIR")
        .or_else(|| home.as_ref().map(|h| h.join(".claude")))
        .map(|d| d.join("settings.json"));
    let codex_home = env_dir("CODEX_HOME").or_else(|| home.as_ref().map(|h| h.join(".codex")));

    let claude_desktop = if cfg!(target_os = "macos") {
        home.as_ref()
            .map(|h| h.join("Library/Application Support/Claude/claude_desktop_config.json"))
    } else if cfg!(windows) {
        env_dir("APPDATA").map(|d| d.join("Claude").join("claude_desktop_config.json"))
    } else {
        env_dir("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
            .map(|d| d.join("Claude").join("claude_desktop_config.json"))
    };

    let candidates: [(&str, &str, &str, Option<PathBuf>); 11] = [
        (
            "claude-code",
            "hook",
            "project",
            Some(PathBuf::from(".claude/settings.json")),
        ),
        ("claude-code", "hook", "user", claude_user),
        (
            "codex",
            "hook",
            "project",
            Some(PathBuf::from(".codex/hooks.json")),
        ),
        (
            "codex",
            "hook",
            "user",
            codex_home.as_ref().map(|d| d.join("hooks.json")),
        ),
        (
            "cursor",
            "hook",
            "project",
            Some(PathBuf::from(".cursor/hooks.json")),
        ),
        (
            "cursor",
            "hook",
            "user",
            home.as_ref().map(|h| h.join(".cursor/hooks.json")),
        ),
        (
            "cursor",
            "mcp",
            "project",
            Some(PathBuf::from(".cursor/mcp.json")),
        ),
        (
            "cursor",
            "mcp",
            "user",
            home.as_ref().map(|h| h.join(".cursor/mcp.json")),
        ),
        (
            "codex",
            "mcp",
            "project",
            Some(PathBuf::from(".codex/config.toml")),
        ),
        (
            "codex",
            "mcp",
            "user",
            codex_home.as_ref().map(|d| d.join("config.toml")),
        ),
        ("claude-desktop", "mcp", "user", claude_desktop),
    ];

    candidates
        .into_iter()
        .map(|(name, kind, scope, path)| AgentEntry {
            name,
            kind,
            scope,
            state: path
                .as_deref()
                .map(inspect_file_for_veripii)
                .unwrap_or(HookState::Absent),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_json(
    healthy: bool,
    version: &str,
    build_flavor: &str,
    pdf_support: bool,
    config: &ConfigStatus,
    global_config: &GlobalConfigStatus,
    git: &GitStatus,
    ocr: &OcrBackendStatus,
    agents: &[AgentEntry],
) -> Value {
    let config_json = match config {
        ConfigStatus::NotFound => json!({ "status": "not_found" }),
        ConfigStatus::Valid {
            path,
            rule_count,
            baseline,
        } => {
            let baseline_json = match baseline {
                None => json!(null),
                Some(BaselineStatus::Valid { path, entries }) => json!({
                    "status": "valid",
                    "path": path.display().to_string(),
                    "entries": entries,
                }),
                Some(BaselineStatus::Invalid { path, error }) => json!({
                    "status": "invalid",
                    "path": path.display().to_string(),
                    "error": error,
                }),
            };
            json!({
                "status": "valid",
                "path": path.display().to_string(),
                "rules": rule_count,
                "baseline": baseline_json,
            })
        }
        ConfigStatus::Invalid { path, error } => json!({
            "status": "invalid",
            "path": path.display().to_string(),
            "error": error,
        }),
    };

    let ocr_json = match ocr {
        OcrBackendStatus::Tesseract { langs } => json!({
            "backend": "tesseract",
            "available": true,
            "langs": langs,
        }),
        OcrBackendStatus::AppleVision => json!({
            "backend": "apple_vision",
            "available": true,
            "langs": null,
        }),
        OcrBackendStatus::None => json!({
            "backend": "none",
            "available": false,
            "langs": null,
        }),
    };

    let agents_json: Vec<Value> = agents
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "kind": a.kind,
                "scope": a.scope,
                "status": a.state.as_str(),
            })
        })
        .collect();

    let global_config_json = match global_config {
        GlobalConfigStatus::Disabled => json!({ "status": "disabled" }),
        GlobalConfigStatus::NotFound { path } => json!({
            "status": "not_found",
            "path": path.as_ref().map(|p| p.display().to_string()),
        }),
        GlobalConfigStatus::Valid {
            path,
            exclude_count,
        } => json!({
            "status": "valid",
            "path": path.display().to_string(),
            "exclude_paths": exclude_count,
        }),
        GlobalConfigStatus::Invalid { path, error } => json!({
            "status": "invalid",
            "path": path.display().to_string(),
            "error": error,
        }),
    };

    json!({
        "healthy": healthy,
        "version": version,
        "build_flavor": build_flavor,
        "pdf_support": pdf_support,
        "config": config_json,
        "global_config": global_config_json,
        "git": {
            "available": git.available,
            "version": git.version,
            "in_repo": git.in_repo,
            "hooks": {
                "pre_push": git.pre_push_hook.as_str(),
                "pre_commit": git.pre_commit_hook.as_str(),
                "pre_commit_config": git.pre_commit_config.as_str(),
            },
        },
        "ocr": ocr_json,
        "agent_integrations": agents_json,
    })
}

#[allow(clippy::too_many_arguments)]
fn print_human(
    healthy: bool,
    version: &str,
    build_flavor: &str,
    pdf_support: bool,
    config: &ConfigStatus,
    global_config: &GlobalConfigStatus,
    git: &GitStatus,
    ocr: &OcrBackendStatus,
    agents: &[AgentEntry],
) {
    println!("veripii doctor");
    println!("  [ok]   binary: v{version} ({build_flavor})");
    println!(
        "  [{}] pdf: {}",
        if pdf_support { "ok" } else { "info" },
        if pdf_support {
            "enabled"
        } else {
            "disabled (built without `pdf` feature)"
        }
    );

    match config {
        ConfigStatus::NotFound => {
            println!(
                "  [info] config: no veripii.toml found (using built-in defaults; run `veripii config init` to create one)"
            );
        }
        ConfigStatus::Valid {
            path,
            rule_count,
            baseline,
        } => {
            println!("  [ok]   config: {} ({rule_count} rules)", path.display());
            if let Some(BaselineStatus::Valid { path, entries }) = baseline {
                println!("  [ok]   baseline: {} ({entries} entries)", path.display());
            }
        }
        ConfigStatus::Invalid { path, error } => {
            println!("  [fail] config: {} ({error})", path.display());
        }
    }

    match global_config {
        GlobalConfigStatus::Disabled => {
            println!("  [info] global config: disabled");
        }
        GlobalConfigStatus::NotFound { path } => {
            if let Some(path) = path {
                println!("  [info] global config: not found ({})", path.display());
            } else {
                println!("  [info] global config: not found");
            }
        }
        GlobalConfigStatus::Valid {
            path,
            exclude_count,
        } => {
            println!(
                "  [ok]   global config: {} ({exclude_count} exclude_paths)",
                path.display()
            );
        }
        GlobalConfigStatus::Invalid { path, error } => {
            println!("  [fail] global config: {} ({error})", path.display());
        }
    }

    if git.available {
        let ver = git.version.as_deref().unwrap_or("git");
        if git.in_repo {
            println!(
                "  [ok]   git: {ver} (repo detected; pre-push: {}, pre-commit: {}, .pre-commit-config.yaml: {})",
                git.pre_push_hook.as_str(),
                git.pre_commit_hook.as_str(),
                git.pre_commit_config.as_str()
            );
        } else {
            println!("  [ok]   git: {ver} (not inside a Git repository)");
        }
    } else {
        println!("  [info] git: not found on PATH");
    }

    match ocr {
        OcrBackendStatus::Tesseract { langs } => {
            let lang_label = langs.as_deref().unwrap_or("default");
            println!("  [ok]   ocr: tesseract (langs: {lang_label})");
        }
        OcrBackendStatus::AppleVision => {
            println!("  [ok]   ocr: Apple Vision");
        }
        OcrBackendStatus::None => {
            println!("  [info] ocr: none (install tesseract for image/scanned-PDF OCR)");
        }
    }

    let configured: Vec<String> = agents
        .iter()
        .filter(|a| a.state == HookState::ConfiguredVeripii)
        .map(|a| format!("{} {} ({})", a.name, a.kind, a.scope))
        .collect();
    if configured.is_empty() {
        println!("  [info] agents: no veripii hooks or MCP configs detected");
    } else {
        println!("  [ok]   agents: {}", configured.join(", "));
    }

    println!("status: {}", if healthy { "healthy" } else { "unhealthy" });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_file_for_veripii_distinguishes_absent_other_and_configured() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(inspect_file_for_veripii(&missing), HookState::Absent);

        let other = dir.path().join("other.json");
        std::fs::write(&other, "{\"hooks\":{}}").unwrap();
        assert_eq!(inspect_file_for_veripii(&other), HookState::PresentOther);

        let configured = dir.path().join("veripii.json");
        std::fs::write(&configured, "{\"command\":\"veripii hook --agent claude\"}").unwrap();
        assert_eq!(
            inspect_file_for_veripii(&configured),
            HookState::ConfiguredVeripii
        );
    }

    #[test]
    fn inspect_file_for_veripii_ignores_commented_out_and_disabled_lines() {
        let dir = tempfile::tempdir().unwrap();

        let commented = dir.path().join("commented.sh");
        std::fs::write(
            &commented,
            "#!/bin/sh\n# veripii scan git --staged\n  # veripii disabled\necho ok # veripii disabled\n// veripii\n",
        )
        .unwrap();
        assert_eq!(
            inspect_file_for_veripii(&commented),
            HookState::PresentOther
        );

        let quoted_hash_before_cmd = dir.path().join("quoted.sh");
        std::fs::write(
            &quoted_hash_before_cmd,
            "#!/bin/sh\necho \"note # not a comment\" && veripii scan git --staged\n",
        )
        .unwrap();
        assert_eq!(
            inspect_file_for_veripii(&quoted_hash_before_cmd),
            HookState::ConfiguredVeripii
        );
    }

    #[cfg(unix)]
    #[test]
    fn inspect_git_hook_requires_executable_permission_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("pre-push");
        std::fs::write(&hook, "#!/bin/sh\nveripii scan git --pre-push\n").unwrap();

        // Not executable -> PresentOther even though veripii is invoked.
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(inspect_git_hook_for_veripii(&hook), HookState::PresentOther);

        // Executable -> ConfiguredVeripii.
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            inspect_git_hook_for_veripii(&hook),
            HookState::ConfiguredVeripii
        );

        // Executable but commented out -> PresentOther.
        std::fs::write(&hook, "#!/bin/sh\n# veripii disabled\n").unwrap();
        assert_eq!(inspect_git_hook_for_veripii(&hook), HookState::PresentOther);

        // Executable with string literal containing veripii -> PresentOther.
        std::fs::write(&hook, "#!/bin/sh\necho \"veripii disabled\"\n").unwrap();
        assert_eq!(inspect_git_hook_for_veripii(&hook), HookState::PresentOther);

        // Executable with quoted path invocation -> ConfiguredVeripii.
        std::fs::write(
            &hook,
            "#!/bin/sh\nexec \"/usr/local/bin/veripii\" scan git --pre-push\n",
        )
        .unwrap();
        assert_eq!(
            inspect_git_hook_for_veripii(&hook),
            HookState::ConfiguredVeripii
        );
    }

    #[test]
    fn line_invokes_veripii_command_recognizes_veripii_net_and_env_prefix() {
        assert!(line_invokes_veripii_command("veripii-net scan pre-push"));
        assert!(line_invokes_veripii_command(
            "'C:\\tools\\veripii-net.exe' scan pre-push"
        ));
        assert!(line_invokes_veripii_command("env veripii scan pre-push"));
        assert!(line_invokes_veripii_command(
            "env FOO=1 veripii-net scan pre-push"
        ));
        assert!(line_invokes_veripii_command(
            "exec veripii-net scan pre-push"
        ));
        assert!(!line_invokes_veripii_command("env FOO=1 echo veripii-net"));
        assert!(!line_invokes_veripii_command("other-veripii-net scan"));
    }

    #[test]
    fn check_config_reports_invalid_when_explicit_toml_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let bad_cfg = dir.path().join("bad.toml");
        std::fs::write(&bad_cfg, "[scan\nbroken").unwrap();
        assert!(matches!(
            check_config(Some(&bad_cfg)),
            ConfigStatus::Invalid { .. }
        ));
    }

    #[test]
    fn check_config_reports_valid_for_default_toml() {
        let dir = tempfile::tempdir().unwrap();
        let good_cfg = dir.path().join("veripii.toml");
        std::fs::write(&good_cfg, "[scan]\nocr = false\n").unwrap();
        assert!(matches!(
            check_config(Some(&good_cfg)),
            ConfigStatus::Valid { .. }
        ));
    }
}
