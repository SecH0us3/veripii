#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

#[derive(Default)]
struct ScanState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Serialize)]
struct DefaultPaths {
    binary: String,
    target: String,
}

#[derive(Debug, Clone, Serialize)]
struct EngineInfo {
    found: bool,
    version: String,
    binary: String,
    model_info: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RuleInfo {
    id: String,
    category: String,
    description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct TargetMeta {
    path: String,
    name: String,
    exists: bool,
    is_dir: bool,
    is_git_repo: bool,
    is_tar_image: bool,
    recommended_mode: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ScanRequest {
    binary: String,
    target: String,
    mode: String,
    git_diff_mode: Option<String>,
    git_base: Option<String>,
    git_head: Option<String>,
    scan_commit_trailers: bool,
    image_base: Option<String>,
    image_platform: Option<String>,
    ai: bool,
    ai_threshold: Option<f32>,
    max_ai_calls: Option<usize>,
    only_categories: Vec<String>,
    decode_base64: bool,
    warn_exit_code: bool,
    fail_on_skipped: bool,
    fail_on_inline_allow: bool,
    no_path_ignores: bool,
    name_email_line: Option<String>,
    max_findings_per_file: Option<usize>,
    unsafe_unredacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum JsonlRecord {
    Finding { finding: FindingDto },
    Summary { summary: SummaryDto },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocationDto {
    path: String,
    line: Option<u32>,
    column: Option<u32>,
    commit_oid: Option<String>,
    container: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RedactedDto {
    length: usize,
    fingerprint: String,
    preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FindingDto {
    rule_id: String,
    category: String,
    verdict: String,
    location: LocationDto,
    redacted: RedactedDto,
    suppression_reason: Option<String>,
    rule_description: Option<String>,
    ai_decision: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct SummaryDto {
    units_scanned: usize,
    bytes_scanned: u64,
    duration_ms: u64,
    hard_blocks: usize,
    blocks: usize,
    warns: usize,
    suppressed_by_ai: usize,
    ignored: usize,
    skipped: usize,
    skipped_by_reason: BTreeMap<String, usize>,
    by_category: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
struct FinishedEvent {
    exit_code: Option<i32>,
    stopped: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ValidationResult {
    ok: bool,
    output: String,
}

fn cli_exe_name() -> &'static str {
    if cfg!(windows) {
        "veripii.exe"
    } else {
        "veripii"
    }
}

fn parse_semver(version_output: &str) -> Option<(u64, u64, u64)> {
    for token in version_output.split_whitespace() {
        let core = token.trim_start_matches('v').split('-').next()?;
        let mut parts = core.split('.');
        if let (Some(maj), Some(min), Some(pat)) = (parts.next(), parts.next(), parts.next())
            && parts.next().is_none()
            && let (Ok(maj), Ok(min), Ok(pat)) =
                (maj.parse::<u64>(), min.parse::<u64>(), pat.parse::<u64>())
        {
            return Some((maj, min, pat));
        }
    }
    None
}

fn probe_binary_version(bin: &str) -> Option<(u64, u64, u64)> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_semver(&stdout)
}

fn discover_binary() -> String {
    if let Ok(env_bin) = std::env::var("VERIPII_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            return trimmed.to_string();
        }
    }

    let exe_name = cli_exe_name();
    let mut candidates: Vec<String> = Vec::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let s = p.to_string_lossy().into_owned();
            if !candidates.contains(&s) {
                candidates.push(s);
            }
        }
    };

    if let Ok(current_exe) = std::env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        push_if_file(dir.join(exe_name));
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Some(manifest_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        roots.push(manifest_root.to_path_buf());
    }

    for root in roots {
        for profile in ["release", "debug"] {
            push_if_file(root.join("target").join(profile).join(exe_name));
        }
    }

    let path_bin = "veripii".to_string();
    if !candidates.contains(&path_bin) {
        candidates.push(path_bin);
    }

    let mut best: Option<(String, (u64, u64, u64))> = None;
    for candidate in candidates {
        if let Some(ver) = probe_binary_version(&candidate) {
            match &best {
                Some((_, best_ver)) if ver <= *best_ver => {}
                _ => best = Some((candidate, ver)),
            }
        }
    }

    best.map(|(bin, _)| bin)
        .unwrap_or_else(|| "veripii".to_string())
}

fn config_path_for(target: &str) -> PathBuf {
    let p = Path::new(target);
    let dir = if p.is_file() {
        p.parent().unwrap_or_else(|| Path::new("."))
    } else {
        p
    };
    dir.join("veripii.toml")
}

fn resolve_finding_on_disk(target: &str, finding_path: &str) -> Result<PathBuf, String> {
    let disk_part = finding_path
        .split("!/")
        .next()
        .unwrap_or(finding_path)
        .trim();
    if disk_part.is_empty() || disk_part.starts_with('<') {
        return Err(
            "This finding comes from virtual input (stdin/commit message), not a file on disk."
                .to_string(),
        );
    }
    let candidate = Path::new(disk_part);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        let base = Path::new(target);
        if base.is_file() {
            base.to_path_buf()
        } else {
            base.join(candidate)
        }
    };
    if !resolved.exists() {
        return Err(format!(
            "File not found on current disk (may exist only in Git history): {}",
            resolved.display()
        ));
    }
    Ok(resolved)
}

fn build_scan_args(req: &ScanRequest, jsonl: bool) -> Vec<String> {
    let mut args = if jsonl {
        vec!["--format".to_string(), "jsonl".to_string()]
    } else {
        Vec::new()
    };

    if req.ai {
        args.push("--ai".to_string());
        if let Some(th) = req.ai_threshold {
            args.push("--ai-threshold".to_string());
            args.push(format!("{th:.2}"));
        }
        if let Some(calls) = req.max_ai_calls {
            args.push("--max-ai-calls".to_string());
            args.push(calls.to_string());
        }
    } else {
        args.push("--no-ai".to_string());
    }

    if !req.only_categories.is_empty() && req.only_categories.len() < 4 {
        args.push("--only".to_string());
        args.push(req.only_categories.join(","));
    }
    if req.decode_base64 {
        args.push("--decode-base64".to_string());
    }
    if req.warn_exit_code {
        args.push("--warn-exit-code".to_string());
    }
    if req.fail_on_skipped {
        args.push("--fail-on-skipped".to_string());
    }
    if req.fail_on_inline_allow {
        args.push("--fail-on-inline-allow".to_string());
    }
    if req.no_path_ignores {
        args.push("--no-path-ignores".to_string());
    }
    if let Some(ref mode) = req.name_email_line
        && !mode.is_empty()
    {
        args.push("--name-email-line".to_string());
        args.push(mode.clone());
    }
    if let Some(cap) = req.max_findings_per_file {
        args.push("--max-findings-per-file".to_string());
        args.push(cap.to_string());
    }
    if req.scan_commit_trailers {
        args.push("--scan-commit-trailers".to_string());
    }
    if req.unsafe_unredacted {
        args.push("--unsafe-unredacted".to_string());
    }

    let cfg = config_path_for(&req.target);
    if cfg.is_file() {
        args.push("--config".to_string());
        args.push(cfg.to_string_lossy().into_owned());
    }

    match req.mode.as_str() {
        "git_history" => {
            args.extend([
                "scan".to_string(),
                "git".to_string(),
                "--repo".to_string(),
                req.target.clone(),
                "--all-history".to_string(),
            ]);
        }
        "git_diff" => {
            args.extend([
                "scan".to_string(),
                "git".to_string(),
                "--repo".to_string(),
                req.target.clone(),
            ]);
            if let Some(ref gm) = req.git_diff_mode
                && !gm.is_empty()
            {
                args.push("--mode".to_string());
                args.push(gm.clone());
            }
            if req.git_diff_mode.as_deref() != Some("staged") {
                if let Some(ref base) = req.git_base
                    && !base.trim().is_empty()
                {
                    args.push("--base".to_string());
                    args.push(base.trim().to_string());
                }
                if let Some(ref head) = req.git_head
                    && !head.trim().is_empty()
                {
                    args.push("--head".to_string());
                    args.push(head.trim().to_string());
                }
            }
        }
        "image" => {
            args.extend([
                "scan".to_string(),
                "image".to_string(),
                "--input".to_string(),
                req.target.clone(),
            ]);
            if let Some(ref base_img) = req.image_base
                && !base_img.trim().is_empty()
            {
                args.push("--base-image".to_string());
                args.push(base_img.trim().to_string());
            }
            if let Some(ref plat) = req.image_platform
                && !plat.trim().is_empty()
            {
                args.push("--platform".to_string());
                args.push(plat.trim().to_string());
            }
        }
        _ => {
            args.extend(["scan".to_string(), "fs".to_string(), req.target.clone()]);
        }
    }

    args
}

fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | ',' | '~')
    });
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn parse_rules_list(output: &str) -> Vec<RuleInfo> {
    let mut rules = Vec::new();
    let mut in_rules = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed == "Rules:" {
            in_rules = true;
            continue;
        }
        if !in_rules || trimmed.is_empty() {
            continue;
        }
        let Some(bracket_start) = trimmed.find('[') else {
            continue;
        };
        let Some(bracket_rel_end) = trimmed[bracket_start..].find(']') else {
            continue;
        };
        let bracket_end = bracket_start + bracket_rel_end;
        let id = trimmed[..bracket_start].trim().to_string();
        let category = trimmed[bracket_start + 1..bracket_end].trim().to_string();
        let description = trimmed[bracket_end + 1..].trim().to_string();
        if !id.is_empty() && !category.is_empty() {
            rules.push(RuleInfo {
                id,
                category,
                description,
            });
        }
    }
    rules
}

fn inspect_target_pure(path: &str, exists: bool, is_dir: bool, is_git_repo: bool) -> TargetMeta {
    let lower = path.to_ascii_lowercase();
    let is_tar_image = !is_dir
        && (lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz"));
    let recommended_mode = if is_tar_image {
        "image"
    } else if is_git_repo {
        "git_history"
    } else {
        "fs"
    };
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(path)
        .to_string();
    TargetMeta {
        path: path.to_string(),
        name,
        exists,
        is_dir,
        is_git_repo,
        is_tar_image,
        recommended_mode: recommended_mode.to_string(),
    }
}

#[tauri::command]
fn default_paths() -> DefaultPaths {
    let binary = discover_binary();
    let target = std::env::var("VERIPII_DEFAULT_TARGET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && Path::new(s).exists())
        .unwrap_or_else(|| {
            std::env::current_dir()
                .map(|p| {
                    let resolved = if p.ends_with(Path::new("desktop").join("src-tauri")) {
                        p.parent()
                            .and_then(|parent| parent.parent())
                            .map(Path::to_path_buf)
                            .unwrap_or(p)
                    } else {
                        p
                    };
                    resolved.to_string_lossy().into_owned()
                })
                .unwrap_or_else(|_| ".".to_string())
        });
    DefaultPaths { binary, target }
}

#[tauri::command]
fn preview_cli_command(req: ScanRequest) -> String {
    let bin = if req.binary.trim().is_empty() {
        "veripii".to_string()
    } else {
        req.binary.clone()
    };
    let mut parts = vec![shell_quote(&bin)];
    parts.extend(
        build_scan_args(&req, false)
            .into_iter()
            .map(|a| shell_quote(&a)),
    );
    parts.join(" ")
}

#[tauri::command]
fn check_engine(binary: String) -> EngineInfo {
    let bin = if binary.trim().is_empty() {
        discover_binary()
    } else {
        binary
    };
    match Command::new(&bin).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let model_info = Command::new(&bin)
                .args(["models", "info"])
                .output()
                .ok()
                .filter(|m| m.status.success())
                .map(|m| String::from_utf8_lossy(&m.stdout).trim().to_string())
                .filter(|s| !s.is_empty());
            EngineInfo {
                found: true,
                version,
                binary: bin,
                model_info,
                error: None,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            EngineInfo {
                found: false,
                version: String::new(),
                binary: bin,
                model_info: None,
                error: Some(if err.is_empty() {
                    format!("exited with status {}", out.status)
                } else {
                    err
                }),
            }
        }
        Err(e) => EngineInfo {
            found: false,
            version: String::new(),
            binary: bin,
            model_info: None,
            error: Some(e.to_string()),
        },
    }
}

#[tauri::command]
fn list_rules(binary: String) -> Result<Vec<RuleInfo>, String> {
    let bin = if binary.trim().is_empty() {
        discover_binary()
    } else {
        binary
    };
    let out = Command::new(&bin)
        .args(["rules", "list"])
        .output()
        .map_err(|e| format!("failed to run '{bin} rules list': {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("'{bin} rules list' exited with {}", out.status)
        } else {
            stderr
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_rules_list(&stdout))
}

#[tauri::command]
fn inspect_target(path: String) -> TargetMeta {
    let p = Path::new(&path);
    let exists = p.exists();
    let is_dir = p.is_dir();
    let is_git_repo = is_dir && p.join(".git").exists();
    inspect_target_pure(&path, exists, is_dir, is_git_repo)
}

#[tauri::command]
async fn pick_folder(app: AppHandle) -> Result<Option<String>, String> {
    let (tx, rx) = mpsc::channel();
    app.dialog().file().pick_folder(move |path| {
        let _ = tx.send(path.and_then(|p| p.into_path().ok()));
    });
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|e| format!("dialog error: {e}"))?;
    Ok(picked.map(|p| p.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn pick_file(app: AppHandle) -> Result<Option<String>, String> {
    let (tx, rx) = mpsc::channel();
    app.dialog().file().pick_file(move |path| {
        let _ = tx.send(path.and_then(|p| p.into_path().ok()));
    });
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|e| format!("dialog error: {e}"))?;
    Ok(picked.map(|p| p.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn pick_binary(app: AppHandle) -> Result<Option<String>, String> {
    let (tx, rx) = mpsc::channel();
    app.dialog().file().pick_file(move |path| {
        let _ = tx.send(path.and_then(|p| p.into_path().ok()));
    });
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|e| format!("dialog error: {e}"))?;
    Ok(picked.map(|p| p.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn export_report(
    app: AppHandle,
    default_name: String,
    content: String,
) -> Result<Option<String>, String> {
    let (tx, rx) = mpsc::channel();
    app.dialog()
        .file()
        .set_file_name(&default_name)
        .save_file(move |path| {
            let _ = tx.send(path.and_then(|p| p.into_path().ok()));
        });
    let chosen = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|e| format!("dialog error: {e}"))?;
    let Some(path) = chosen else {
        return Ok(None);
    };
    std::fs::write(&path, content).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[tauri::command]
fn open_finding_file(app: AppHandle, target: String, finding_path: String) -> Result<(), String> {
    let resolved = resolve_finding_on_disk(&target, &finding_path)?;
    app.opener()
        .open_path(resolved.to_string_lossy().into_owned(), None::<&str>)
        .map_err(|e| format!("cannot open file: {e}"))
}

#[tauri::command]
fn reveal_finding_file(app: AppHandle, target: String, finding_path: String) -> Result<(), String> {
    let resolved = resolve_finding_on_disk(&target, &finding_path)?;
    app.opener()
        .reveal_item_in_dir(&resolved)
        .map_err(|e| format!("cannot reveal file: {e}"))
}

#[tauri::command]
fn open_repo_url(app: AppHandle) -> Result<(), String> {
    app.opener()
        .open_url("https://github.com/SecH0us3/veripii", None::<&str>)
        .map_err(|e| format!("cannot open browser: {e}"))
}

fn kill_existing(state: &ScanState) {
    state.running.store(false, Ordering::SeqCst);
    if let Some(mut child) = state.child.lock().unwrap().take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[tauri::command]
fn start_scan(app: AppHandle, state: State<'_, ScanState>, req: ScanRequest) -> Result<(), String> {
    kill_existing(&state);

    let mut cmd = Command::new(&req.binary);
    cmd.args(build_scan_args(&req, true));
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", req.binary))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    {
        let mut slot = state.child.lock().unwrap();
        *slot = Some(child);
    }
    state.running.store(true, Ordering::SeqCst);

    let stdout_handle = stdout.map(|out| {
        let app_handle = app.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(out);
            let mut batch: Vec<FindingDto> = Vec::with_capacity(50);
            let mut last_flush = Instant::now();
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(rec) = serde_json::from_str::<JsonlRecord>(&line) {
                    match rec {
                        JsonlRecord::Finding { finding } => {
                            batch.push(finding);
                            if batch.len() >= 50
                                || last_flush.elapsed() >= Duration::from_millis(100)
                            {
                                let payload = std::mem::take(&mut batch);
                                let _ = app_handle.emit("veripii:findings", payload);
                                last_flush = Instant::now();
                            }
                        }
                        JsonlRecord::Summary { summary } => {
                            if !batch.is_empty() {
                                let payload = std::mem::take(&mut batch);
                                let _ = app_handle.emit("veripii:findings", payload);
                            }
                            let _ = app_handle.emit("veripii:summary", summary);
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let _ = app_handle.emit("veripii:findings", batch);
            }
        })
    });

    let stderr_handle = stderr.map(|err| {
        let app_handle = app.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(err);
            let mut log_batch: Vec<String> = Vec::with_capacity(32);
            let mut last_flush = Instant::now();
            for line in reader.lines().map_while(Result::ok) {
                if line.contains("[Pass ") {
                    let _ = app_handle.emit("veripii:progress", &line);
                }
                log_batch.push(line);
                if log_batch.len() >= 32 || last_flush.elapsed() >= Duration::from_millis(120) {
                    let payload = std::mem::take(&mut log_batch);
                    let _ = app_handle.emit("veripii:logs", payload);
                    last_flush = Instant::now();
                }
            }
            if !log_batch.is_empty() {
                let _ = app_handle.emit("veripii:logs", log_batch);
            }
        })
    });

    let child_arc = Arc::clone(&state.child);
    let running_flag = Arc::clone(&state.running);
    let app_handle = app;
    std::thread::spawn(move || {
        let (exit_code, stopped) = loop {
            std::thread::sleep(Duration::from_millis(80));
            let mut guard = child_arc.lock().unwrap();
            let Some(c) = guard.as_mut() else {
                break (None, !running_flag.swap(false, Ordering::SeqCst));
            };
            match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    let was_running = running_flag.swap(false, Ordering::SeqCst);
                    break (status.code(), !was_running);
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running_flag.store(false, Ordering::SeqCst);
                    break (None, false);
                }
            }
        };

        if let Some(handle) = stdout_handle {
            let _ = handle.join();
        }
        if let Some(handle) = stderr_handle {
            let _ = handle.join();
        }
        let _ = app_handle.emit("veripii:finished", FinishedEvent { exit_code, stopped });
    });

    Ok(())
}

#[tauri::command]
fn stop_scan(state: State<'_, ScanState>) -> Result<(), String> {
    kill_existing(&state);
    Ok(())
}

#[tauri::command]
fn load_config(target: String) -> Result<String, String> {
    let path = config_path_for(&target);
    if path.is_file() {
        std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    } else {
        Ok(
            "# veripii.toml\n[scan]\nai_enabled = false\nextract_containers = true\nexclude_paths = []\n"
                .to_string(),
        )
    }
}

#[tauri::command]
fn save_config(target: String, content: String) -> Result<String, String> {
    let path = config_path_for(&target);
    std::fs::write(&path, content).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!("Saved {}", path.display()))
}

#[tauri::command]
fn validate_config(binary: String, target: String) -> Result<ValidationResult, String> {
    let path = config_path_for(&target);
    let out = Command::new(&binary)
        .args(["config", "validate", "--config"])
        .arg(&path)
        .output()
        .map_err(|e| format!("failed to run '{binary}': {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let combined = [stdout, stderr]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ValidationResult {
        ok: out.status.success(),
        output: if combined.is_empty() {
            "Configuration is valid.".to_string()
        } else {
            combined
        },
    })
}

#[tauri::command]
fn append_exclude_path(target: String, path_glob: String) -> Result<String, String> {
    let path = config_path_for(&target);
    let current = if path.is_file() {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
    } else {
        "[scan]\nexclude_paths = []\n".to_string()
    };
    let escaped = path_glob.replace('\\', "\\\\").replace('"', "\\\"");
    let entry = format!("\"{escaped}\"");
    if current.contains(&entry) {
        return Ok(format!("{path_glob} is already in {}", path.display()));
    }
    let updated = if let Some(idx) = current.find("exclude_paths")
        && let Some(bracket) = current[idx..].find('[')
    {
        let insert_at = idx + bracket + 1;
        let (head, tail) = current.split_at(insert_at);
        if tail.trim_start().starts_with(']') {
            format!("{head}\n  {entry},\n{tail}")
        } else {
            format!("{head}\n  {entry},{tail}")
        }
    } else if current.contains("[scan]") {
        current.replacen("[scan]", &format!("[scan]\nexclude_paths = [{entry}]"), 1)
    } else {
        format!("{current}\n[scan]\nexclude_paths = [{entry}]\n")
    };
    std::fs::write(&path, updated).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!("Added {entry} to {}", path.display()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(ScanState::default())
        .invoke_handler(tauri::generate_handler![
            default_paths,
            preview_cli_command,
            check_engine,
            list_rules,
            inspect_target,
            pick_folder,
            pick_file,
            pick_binary,
            export_report,
            open_finding_file,
            reveal_finding_file,
            open_repo_url,
            start_scan,
            stop_scan,
            load_config,
            save_config,
            validate_config,
            append_exclude_path,
        ])
        .build(tauri::generate_context!())
        .expect("error while building veripii Desktop")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                kill_existing(&app_handle.state::<ScanState>());
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(mode: &str) -> ScanRequest {
        ScanRequest {
            binary: "veripii".to_string(),
            target: "/tmp/nonexistent-repo".to_string(),
            mode: mode.to_string(),
            git_diff_mode: None,
            git_base: None,
            git_head: None,
            scan_commit_trailers: false,
            image_base: None,
            image_platform: None,
            ai: true,
            ai_threshold: Some(0.85),
            max_ai_calls: Some(500),
            only_categories: vec![
                "pci".to_string(),
                "national_id".to_string(),
                "contact".to_string(),
                "binary_dump".to_string(),
            ],
            decode_base64: false,
            warn_exit_code: false,
            fail_on_skipped: false,
            fail_on_inline_allow: false,
            no_path_ignores: false,
            name_email_line: None,
            max_findings_per_file: Some(100),
            unsafe_unredacted: false,
        }
    }

    #[test]
    fn config_path_resolves_for_dir_and_file() {
        let dir = std::env::temp_dir();
        let file = dir.join("export.csv");
        let _ = std::fs::write(&file, "a,b\n");
        assert_eq!(
            config_path_for(file.to_str().unwrap()),
            dir.join("veripii.toml")
        );
        let _ = std::fs::remove_file(&file);
        assert_eq!(
            config_path_for("/tmp/project"),
            PathBuf::from("/tmp/project/veripii.toml")
        );
    }

    #[test]
    fn resolve_finding_strips_container_and_rejects_virtual() {
        assert!(resolve_finding_on_disk(".", "<stdin>").is_err());
        assert!(resolve_finding_on_disk(".", "").is_err());
        assert!(resolve_finding_on_disk("/tmp", "missing-in-history.txt").is_err());

        let tmp = std::env::temp_dir().join("veripii_desktop_test_archive.zip");
        let _ = std::fs::write(&tmp, b"zip");
        let res = resolve_finding_on_disk(
            std::env::temp_dir().to_str().unwrap(),
            "veripii_desktop_test_archive.zip!/inner/file.csv",
        );
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(res.unwrap(), tmp);
    }

    #[test]
    fn build_scan_args_handles_modes_and_flags() {
        let fs_args = build_scan_args(&sample_req("fs"), true);
        assert!(fs_args.starts_with(&[
            "--format".to_string(),
            "jsonl".to_string(),
            "--ai".to_string(),
            "--ai-threshold".to_string(),
            "0.85".to_string(),
            "--max-ai-calls".to_string(),
            "500".to_string(),
        ]));
        assert!(fs_args.ends_with(&[
            "scan".to_string(),
            "fs".to_string(),
            "/tmp/nonexistent-repo".to_string(),
        ]));

        let cli_args = build_scan_args(&sample_req("fs"), false);
        assert!(!cli_args.contains(&"--format".to_string()));
        assert!(!cli_args.contains(&"jsonl".to_string()));
        assert!(cli_args.starts_with(&["--ai".to_string()]));

        let mut git_req = sample_req("git_diff");
        git_req.ai = false;
        git_req.only_categories = vec!["pci".to_string(), "contact".to_string()];
        git_req.git_diff_mode = Some("commits".to_string());
        git_req.git_base = Some("origin/main".to_string());
        git_req.git_head = Some("HEAD".to_string());
        git_req.scan_commit_trailers = true;
        let git_args = build_scan_args(&git_req, true);
        assert!(git_args.contains(&"--no-ai".to_string()));
        assert!(git_args.contains(&"--only".to_string()));
        assert!(git_args.contains(&"pci,contact".to_string()));
        assert!(git_args.contains(&"--scan-commit-trailers".to_string()));
        assert!(git_args.ends_with(&[
            "scan".to_string(),
            "git".to_string(),
            "--repo".to_string(),
            "/tmp/nonexistent-repo".to_string(),
            "--mode".to_string(),
            "commits".to_string(),
            "--base".to_string(),
            "origin/main".to_string(),
            "--head".to_string(),
            "HEAD".to_string(),
        ]));

        let mut img_req = sample_req("image");
        img_req.image_base = Some("base.tar".to_string());
        img_req.image_platform = Some("linux/amd64".to_string());
        let img_args = build_scan_args(&img_req, true);
        assert!(img_args.ends_with(&[
            "scan".to_string(),
            "image".to_string(),
            "--input".to_string(),
            "/tmp/nonexistent-repo".to_string(),
            "--base-image".to_string(),
            "base.tar".to_string(),
            "--platform".to_string(),
            "linux/amd64".to_string(),
        ]));

        let mut staged_req = sample_req("git_diff");
        staged_req.git_diff_mode = Some("staged".to_string());
        staged_req.git_base = Some("HEAD~1".to_string());
        staged_req.git_head = Some("HEAD".to_string());
        let staged_args = build_scan_args(&staged_req, true);
        assert!(!staged_args.contains(&"--base".to_string()));
        assert!(!staged_args.contains(&"--head".to_string()));
        assert!(staged_args.ends_with(&[
            "scan".to_string(),
            "git".to_string(),
            "--repo".to_string(),
            "/tmp/nonexistent-repo".to_string(),
            "--mode".to_string(),
            "staged".to_string(),
        ]));
    }

    #[test]
    fn parse_rules_list_extracts_rules() {
        let sample = "\
Categories:
  pci            PCI / Payment

Rules:
  pci.pan                    [pci] Payment card Primary Account Number (PAN) validated with Luhn
  us.ssn_dashed              [national_id] US Social Security Number (dashed)
  contact.email              [contact] Email address
";
        let rules = parse_rules_list(sample);
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0],
            RuleInfo {
                id: "pci.pan".to_string(),
                category: "pci".to_string(),
                description: "Payment card Primary Account Number (PAN) validated with Luhn"
                    .to_string(),
            }
        );
        assert_eq!(rules[1].category, "national_id");
        assert_eq!(rules[2].id, "contact.email");
    }

    #[test]
    fn inspect_target_pure_recommends_expected_modes() {
        let tar = inspect_target_pure("/tmp/app-image.tar", true, false, false);
        assert!(tar.is_tar_image);
        assert_eq!(tar.recommended_mode, "image");
        assert_eq!(tar.name, "app-image.tar");

        let repo = inspect_target_pure("/tmp/my-repo", true, true, true);
        assert!(repo.is_git_repo);
        assert_eq!(repo.recommended_mode, "git_history");

        let folder = inspect_target_pure("/tmp/exports", true, true, false);
        assert_eq!(folder.recommended_mode, "fs");
    }

    #[test]
    fn parse_semver_handles_standard_and_net_versions() {
        assert_eq!(parse_semver("veripii 0.9.1"), Some((0, 9, 1)));
        assert_eq!(parse_semver("veripii 0.9.1 (veripii-net)"), Some((0, 9, 1)));
        assert_eq!(parse_semver("veripii 1.2.3-rc.1"), Some((1, 2, 3)));
        assert_eq!(parse_semver("unknown output"), None);
    }
}
