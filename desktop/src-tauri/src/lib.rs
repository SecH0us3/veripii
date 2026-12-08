#![forbid(unsafe_code)]

mod discover;
mod ignore;
mod outcome;
mod repo;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use discover::{Trust, discover_binary};
use outcome::{Outcome, outcome};
use repo::{GitInfo, GitKind, git_info};

#[derive(Default)]
struct ScanState {
    /// The running scan, tagged with the id the UI gave it.
    child: Arc<Mutex<Option<(u64, Child)>>>,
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
    trust: Option<Trust>,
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
    git: GitInfo,
    is_tar_image: bool,
    recommended_mode: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ScanRequest {
    #[serde(default)]
    scan_id: u64,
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
    scan_id: u64,
    exit_code: Option<i32>,
    outcome: Outcome,
}

/// Event payload tagged with its scan, so the UI can drop stale events.
#[derive(Debug, Clone, Serialize)]
struct Scoped<T> {
    scan_id: u64,
    data: T,
}

fn emit_scoped<T: Serialize + Clone>(app: &AppHandle, event: &str, scan_id: u64, data: T) {
    let _ = app.emit(event, Scoped { scan_id, data });
}

#[derive(Debug, Clone, Serialize)]
struct ValidationResult {
    ok: bool,
    output: String,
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

/// The file or folder to show for a finding, and whether it is the exact one.
/// A file that only exists in Git history resolves to its nearest folder.
fn resolve_finding_on_disk(target: &str, finding_path: &str) -> Result<(PathBuf, bool), String> {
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
    if resolved.exists() {
        return Ok((resolved, true));
    }
    resolved
        .ancestors()
        .skip(1)
        .find(|p| p.is_dir())
        .map(|p| (p.to_path_buf(), false))
        .ok_or_else(|| format!("Nothing to show for {}", resolved.display()))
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

fn inspect_target_pure(path: &str, exists: bool, is_dir: bool, git: GitInfo) -> TargetMeta {
    let lower = path.to_ascii_lowercase();
    let is_tar_image = !is_dir
        && (lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz"));
    let recommended_mode = if is_tar_image {
        "image"
    } else if matches!(git.kind, GitKind::Root | GitKind::Bare) {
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
        git,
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
    let (bin, trust) = match discover::resolve(&binary) {
        Ok(resolved) => resolved,
        Err(error) => {
            return EngineInfo {
                found: false,
                version: String::new(),
                binary,
                trust: None,
                model_info: None,
                error: Some(error),
            };
        }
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
                trust: Some(trust),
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
                trust: Some(trust),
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
            trust: Some(trust),
            model_info: None,
            error: Some(e.to_string()),
        },
    }
}

#[tauri::command]
fn list_rules(binary: String) -> Result<Vec<RuleInfo>, String> {
    let (bin, _) = discover::resolve(&binary)?;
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
    inspect_target_pure(&path, exists, is_dir, git_info(p))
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

/// Only ever reveals in the file manager: a scanned folder is untrusted, so
/// nothing in it is handed to the OS "open" handler.
#[tauri::command]
fn reveal_finding_file(
    app: AppHandle,
    target: String,
    finding_path: String,
) -> Result<Option<String>, String> {
    let (resolved, exact) = resolve_finding_on_disk(&target, &finding_path)?;
    app.opener()
        .reveal_item_in_dir(&resolved)
        .map_err(|e| format!("cannot reveal file: {e}"))?;
    Ok((!exact).then(|| {
        "File is not on disk (it may exist only in Git history). Showing the nearest folder."
            .to_string()
    }))
}

#[tauri::command]
fn open_repo_url(app: AppHandle) -> Result<(), String> {
    app.opener()
        .open_url("https://github.com/SecH0us3/veripii", None::<&str>)
        .map_err(|e| format!("cannot open browser: {e}"))
}

fn kill_existing(state: &ScanState) {
    if let Some((_, mut child)) = state.child.lock().unwrap().take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[tauri::command]
fn start_scan(app: AppHandle, state: State<'_, ScanState>, req: ScanRequest) -> Result<(), String> {
    kill_existing(&state);

    let (binary, _) = discover::resolve(&req.binary)?;
    let mut cmd = Command::new(&binary);
    cmd.args(build_scan_args(&req, true));
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{binary}': {e}"))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let scan_id = req.scan_id;
    *state.child.lock().unwrap() = Some((scan_id, child));

    let stdout_handle = stdout.map(|out| {
        let app_handle = app.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(out);
            let mut batch: Vec<FindingDto> = Vec::with_capacity(50);
            let mut last_flush = Instant::now();
            let mut received: Option<SummaryDto> = None;
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(rec) = serde_json::from_str::<JsonlRecord>(&line) {
                    match rec {
                        JsonlRecord::Finding { finding } => {
                            batch.push(finding);
                            if batch.len() >= 50
                                || last_flush.elapsed() >= Duration::from_millis(100)
                            {
                                let payload = std::mem::take(&mut batch);
                                emit_scoped(&app_handle, "veripii:findings", scan_id, payload);
                                last_flush = Instant::now();
                            }
                        }
                        JsonlRecord::Summary { summary } => {
                            if !batch.is_empty() {
                                let payload = std::mem::take(&mut batch);
                                emit_scoped(&app_handle, "veripii:findings", scan_id, payload);
                            }
                            received = Some(summary.clone());
                            emit_scoped(&app_handle, "veripii:summary", scan_id, summary);
                        }
                    }
                }
            }
            if !batch.is_empty() {
                emit_scoped(&app_handle, "veripii:findings", scan_id, batch);
            }
            received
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
                    emit_scoped(&app_handle, "veripii:progress", scan_id, line.clone());
                }
                log_batch.push(line);
                if log_batch.len() >= 32 || last_flush.elapsed() >= Duration::from_millis(120) {
                    let payload = std::mem::take(&mut log_batch);
                    emit_scoped(&app_handle, "veripii:logs", scan_id, payload);
                    last_flush = Instant::now();
                }
            }
            if !log_batch.is_empty() {
                emit_scoped(&app_handle, "veripii:logs", scan_id, log_batch);
            }
        })
    });

    let child_arc = Arc::clone(&state.child);
    let app_handle = app;
    std::thread::spawn(move || {
        let (exit_code, stopped) = loop {
            std::thread::sleep(Duration::from_millis(80));
            let mut guard = child_arc.lock().unwrap();
            // An empty slot or another scan's child means this one was stopped.
            let Some((_, c)) = guard.as_mut().filter(|(id, _)| *id == scan_id) else {
                break (None, true);
            };
            match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    break (status.code(), false);
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    break (None, false);
                }
            }
        };

        let summary = stdout_handle.and_then(|h| h.join().ok()).flatten();
        if let Some(handle) = stderr_handle {
            let _ = handle.join();
        }
        let _ = app_handle.emit(
            "veripii:finished",
            FinishedEvent {
                scan_id,
                exit_code,
                outcome: outcome(exit_code, stopped, summary.as_ref()),
            },
        );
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

/// Checks the editor text, so it works before the file is saved.
#[tauri::command]
fn validate_config(binary: String, content: String) -> Result<ValidationResult, String> {
    let mut file = tempfile::Builder::new()
        .prefix("veripii-check-")
        .suffix(".toml")
        .tempfile()
        .map_err(|e| format!("cannot create a temporary file: {e}"))?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("cannot write a temporary file: {e}"))?;
    let (binary, _) = discover::resolve(&binary)?;
    let out = Command::new(&binary)
        .args(["config", "check", "--config"])
        .arg(file.path())
        .output()
        .map_err(|e| format!("failed to run '{binary}': {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let combined = [stdout, stderr]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
        .replace(&*file.path().to_string_lossy(), "veripii.toml");
    Ok(ValidationResult {
        ok: out.status.success(),
        output: if combined.is_empty() {
            "Configuration is valid.".to_string()
        } else {
            combined
        },
    })
}

/// `scanned_target` is what produced the finding, `target` is where to write.
#[tauri::command]
fn append_exclude_path(
    target: String,
    scanned_target: String,
    finding_path: String,
) -> Result<String, String> {
    let pattern = ignore::exclude_pattern(&scanned_target, &finding_path)?;
    let path = config_path_for(&target);
    let current = if path.is_file() {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let Some(updated) = ignore::add_exclude(&current, &pattern)? else {
        return Ok(format!("{pattern} is already in {}", path.display()));
    };
    std::fs::write(&path, updated).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!("Added {pattern} to {}", path.display()))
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
            scan_id: 1,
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
        let dir = std::env::temp_dir();
        assert_eq!(
            resolve_finding_on_disk(dir.to_str().unwrap(), "gone/missing-in-history.txt"),
            Ok((dir.clone(), false))
        );

        let tmp = std::env::temp_dir().join("veripii_desktop_test_archive.zip");
        let _ = std::fs::write(&tmp, b"zip");
        let res = resolve_finding_on_disk(
            std::env::temp_dir().to_str().unwrap(),
            "veripii_desktop_test_archive.zip!/inner/file.csv",
        );
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(res.unwrap(), (tmp, true));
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
        let tar = inspect_target_pure("/tmp/app-image.tar", true, false, GitInfo::default());
        assert!(tar.is_tar_image);
        assert_eq!(tar.recommended_mode, "image");
        assert_eq!(tar.name, "app-image.tar");

        let git = GitInfo {
            kind: GitKind::Root,
            ..GitInfo::default()
        };
        let repo = inspect_target_pure("/tmp/my-repo", true, true, git);
        assert_eq!(repo.recommended_mode, "git_history");

        let folder = inspect_target_pure("/tmp/exports", true, true, GitInfo::default());
        assert_eq!(folder.recommended_mode, "fs");
    }

    /// The CLI built from this checkout (`cargo build --bin veripii`).
    fn real_cli() -> String {
        let bin = std::env::var("VERIPII_BIN").unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/debug")
                .join(discover::cli_exe_name())
                .to_string_lossy()
                .into_owned()
        });
        assert!(
            Path::new(&bin).is_file(),
            "build the CLI first: cargo build --locked --bin veripii ({bin} is missing)"
        );
        bin
    }

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn real_cli_accepts_every_scan_mode_and_reports_a_summary() {
        let bin = real_cli();
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "--quiet"]);
        for n in ["one", "two"] {
            std::fs::write(work.join(n), "hello\n").unwrap();
            git(&work, &["add", n]);
            git(&work, &["commit", "--quiet", "-m", n]);
        }
        git(
            tmp.path(),
            &["clone", "--quiet", "--mirror", "work", "mirror.git"],
        );

        for (mode, dir) in [
            ("fs", "work"),
            ("git_history", "work"),
            ("git_history", "mirror.git"),
            ("git_diff", "work"),
        ] {
            let mut req = sample_req(mode);
            req.target = tmp.path().join(dir).to_string_lossy().into_owned();
            let out = Command::new(&bin)
                .args(build_scan_args(&req, true))
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let summary = stdout.lines().find_map(|l| match serde_json::from_str(l) {
                Ok(JsonlRecord::Summary { summary }) => Some(summary),
                _ => None,
            });
            assert_eq!(
                outcome(out.status.code(), false, summary.as_ref()),
                Outcome::Clean,
                "{mode} {dir}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(summary.unwrap().units_scanned > 0, "{mode} {dir}");
        }

        let mut image = sample_req("image");
        image.image_base = Some("base.tar".to_string());
        image.image_platform = Some("linux/amd64".to_string());
        let out = Command::new(&bin)
            .args(build_scan_args(&image, true))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unexpected argument") && !stderr.contains("unrecognized"),
            "{stderr}"
        );
    }

    #[test]
    fn real_cli_validates_config_text() {
        let bin = real_cli();
        let good =
            validate_config(bin.clone(), "[scan]\nexclude_paths = []\n".to_string()).unwrap();
        assert!(good.ok, "{}", good.output);
        let bad = validate_config(bin, "[scan]\nexclude_paths = [\"[a\"]\n".to_string()).unwrap();
        assert!(!bad.ok);
        assert!(bad.output.contains("exclude_paths"), "{}", bad.output);
    }
}
