//! User-level global configuration (`~/.config/veripii/config.toml`) loading,
//! merging with project configuration, and safe atomic updates for interactive
//! exclusions.

use crate::cli::{CliGitMode, Commands, ScanTarget};
use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use veripii_rules::config::VeripiiConfig;

use crate::agent_hook::home_dir;
use crate::fs_atomic::{self, OverwritePolicy};

pub(crate) const ENV_GLOBAL_CONFIG: &str = "VERIPII_GLOBAL_CONFIG";
pub(crate) const ENV_NO_GLOBAL_CONFIG: &str = "VERIPII_NO_GLOBAL_CONFIG";

/// Resolves the user's global config path:
/// 1. `VERIPII_GLOBAL_CONFIG` if set and non-empty
/// 2. `$XDG_CONFIG_HOME/veripii/config.toml` if `XDG_CONFIG_HOME` is absolute
/// 3. `%APPDATA%\veripii\config.toml` on Windows if `APPDATA` is absolute
/// 4. `~/.config/veripii/config.toml` via `home_dir()`
pub(crate) fn global_config_path() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os(ENV_GLOBAL_CONFIG).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(explicit));
    }
    let abs_env_dir = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    abs_env_dir("XDG_CONFIG_HOME")
        .or_else(|| cfg!(windows).then(|| abs_env_dir("APPDATA")).flatten())
        .or_else(|| home_dir().map(|home| home.join(".config")))
        .map(|dir| dir.join("veripii").join("config.toml"))
}

// One CLI invocation can construct multiple scanners, including in MCP workers.
static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

static APPLIED_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub(crate) fn applied_path() -> Option<&'static Path> {
    APPLIED_PATH.get().map(PathBuf::as_path)
}

fn isolated_command(command: &Option<Commands>) -> bool {
    match command {
        Some(Commands::Hook { .. }) => true,
        Some(Commands::Scan {
            target:
                Some(
                    ScanTarget::Ci { .. }
                    | ScanTarget::PrePush { .. }
                    | ScanTarget::PreReceive { .. }
                    | ScanTarget::Stdin { .. }
                    | ScanTarget::Git {
                        mode: Some(CliGitMode::Staged),
                        ..
                    },
                ),
            ..
        }) => true,
        Some(Commands::Scan {
            target: None,
            raw_target: Some(raw),
        }) => raw == "-" || raw.starts_with("stdin://") || raw.starts_with("ci://"),
        None
        | Some(Commands::Scan {
            target: None,
            raw_target: None,
        }) => !std::io::stdin().is_terminal(),
        _ => false,
    }
}

pub(crate) fn configure(disabled: bool, command: &Option<Commands>) {
    let _ = DISABLED.set(disabled || crate::interactive::is_ci_env() || isolated_command(command));
}

fn is_global_config_disabled() -> bool {
    DISABLED.get().copied().unwrap_or(false)
        || std::env::var(ENV_NO_GLOBAL_CONFIG)
            .ok()
            .is_some_and(|v| v.trim() == "1")
}

/// Returns the target global config path for interactive writes even if the
/// file does not exist yet on disk, unless global config is disabled
/// (`--no-global-config`, `VERIPII_NO_GLOBAL_CONFIG=1`, CI, hooks, `staged`,
/// or stdin).
pub(crate) fn writable_path() -> Option<PathBuf> {
    if is_global_config_disabled() {
        return None;
    }
    global_config_path()
}

fn push_unique<T: PartialEq>(dest: &mut Vec<T>, item: T) {
    if !dest.contains(&item) {
        dest.push(item);
    }
}

/// Merges `global` (base layer) with `project` (override layer).
pub(crate) fn merge_configs(
    global: VeripiiConfig,
    project: VeripiiConfig,
) -> Result<VeripiiConfig, String> {
    // Reject duplicates before shadowing, including a repeated global ID
    // that the project also defines.
    let rule_ids = |cfg: &VeripiiConfig| {
        let mut ids = HashSet::new();
        for rule in &cfg.rules {
            if !ids.insert(rule.id.clone()) {
                return Err(format!("duplicate rule id '{}'", rule.id));
            }
        }
        Ok(ids)
    };
    rule_ids(&global)?;
    let project_ids = rule_ids(&project)?;
    let mut exclude_paths =
        Vec::with_capacity(global.scan.exclude_paths.len() + project.scan.exclude_paths.len());
    for p in global
        .scan
        .exclude_paths
        .into_iter()
        .chain(project.scan.exclude_paths)
    {
        push_unique(&mut exclude_paths, p);
    }

    let mut path_ignores =
        Vec::with_capacity(global.scan.path_ignores.len() + project.scan.path_ignores.len());
    for pi in global
        .scan
        .path_ignores
        .into_iter()
        .chain(project.scan.path_ignores)
    {
        push_unique(&mut path_ignores, pi);
    }

    let mut synthetic_values = Vec::with_capacity(
        global.allowlist.synthetic_values.len() + project.allowlist.synthetic_values.len(),
    );
    for val in global
        .allowlist
        .synthetic_values
        .into_iter()
        .chain(project.allowlist.synthetic_values)
    {
        push_unique(&mut synthetic_values, val);
    }

    let mut value_hashes = Vec::with_capacity(
        global.allowlist.value_hashes.len() + project.allowlist.value_hashes.len(),
    );
    for h in global
        .allowlist
        .value_hashes
        .into_iter()
        .chain(project.allowlist.value_hashes)
    {
        push_unique(&mut value_hashes, h);
    }

    let key_id = match (global.allowlist.key_id, project.allowlist.key_id) {
        (Some(g_id), Some(p_id)) if g_id != p_id && !value_hashes.is_empty() => {
            return Err(format!(
                "conflicting allowlist.key_id between global ('{g_id}') and project ('{p_id}') configs"
            ));
        }
        (g_opt, p_opt) => p_opt.or(g_opt),
    };

    let mut categories = global.categories;
    for (k, v) in project.categories {
        categories.insert(k, v);
    }

    let mut rules = global.rules;
    rules.retain(|rule| !project_ids.contains(&rule.id));
    rules.extend(project.rules);

    Ok(VeripiiConfig {
        scan: veripii_rules::config::ScanSection {
            preset: project.scan.preset.or(global.scan.preset),
            ai_enabled: project.scan.ai_enabled.or(global.scan.ai_enabled),
            ai_model: project.scan.ai_model.or(global.scan.ai_model),
            ai_threshold: project.scan.ai_threshold.or(global.scan.ai_threshold),
            decode_base64: project.scan.decode_base64.or(global.scan.decode_base64),
            warn_exit_code: project.scan.warn_exit_code.or(global.scan.warn_exit_code),
            fail_on_inline_allow: project
                .scan
                .fail_on_inline_allow
                .or(global.scan.fail_on_inline_allow),
            fail_on_skipped: project.scan.fail_on_skipped.or(global.scan.fail_on_skipped),
            exclude_paths,
            scan_commit_trailers: project
                .scan
                .scan_commit_trailers
                .or(global.scan.scan_commit_trailers),
            builtin_path_ignores: project
                .scan
                .builtin_path_ignores
                .or(global.scan.builtin_path_ignores),
            path_ignores,
            name_email_line: project.scan.name_email_line.or(global.scan.name_email_line),
            extract_containers: project
                .scan
                .extract_containers
                .or(global.scan.extract_containers),
            ocr: project.scan.ocr.or(global.scan.ocr),
            scan_filenames: project.scan.scan_filenames.or(global.scan.scan_filenames),
            max_findings_per_file: project
                .scan
                .max_findings_per_file
                .or(global.scan.max_findings_per_file),
            baseline: project.scan.baseline.or(global.scan.baseline),
            interactive: project.scan.interactive.or(global.scan.interactive),
            theme: project.scan.theme.or(global.scan.theme),
        },
        allowlist: veripii_rules::config::AllowlistSection {
            synthetic_values,
            key_id,
            value_hashes,
        },
        categories,
        rules,
    })
}

/// Loads the effective `VeripiiConfig` by merging the optional global config
/// (unless disabled) with the optional project config.
pub(crate) fn load_merged_config(
    project_config_path: Option<&Path>,
) -> Result<VeripiiConfig, String> {
    let project_cfg = match project_config_path {
        Some(path) => VeripiiConfig::from_file(path).map_err(|e| e.to_string())?,
        None => VeripiiConfig::default(),
    };
    merge_with_global(load_global_config()?, project_cfg)
}

/// The user's global config, or `None` when it is disabled or does not exist.
pub(crate) fn load_global_config() -> Result<Option<(PathBuf, VeripiiConfig)>, String> {
    if is_global_config_disabled() {
        return Ok(None);
    }
    let Some(path) = global_config_path().filter(|path| path.exists()) else {
        return Ok(None);
    };
    let cfg = VeripiiConfig::from_file(&path)
        .map_err(|e| format!("global config '{}': {e}", path.display()))?;
    Ok(Some((path, cfg)))
}

pub(crate) fn merge_with_global(
    global: Option<(PathBuf, VeripiiConfig)>,
    project_cfg: VeripiiConfig,
) -> Result<VeripiiConfig, String> {
    let Some((global_path, global_cfg)) = global else {
        return Ok(project_cfg);
    };
    let merged = merge_configs(global_cfg, project_cfg)?;
    let _ = APPLIED_PATH.set(global_path);
    Ok(merged)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GlobalConfigStatus {
    Disabled,
    NotFound { path: Option<PathBuf> },
    Valid { path: PathBuf, exclude_count: usize },
    Invalid { path: PathBuf, error: String },
}

pub(crate) fn inspect_global_config() -> GlobalConfigStatus {
    if is_global_config_disabled() {
        return GlobalConfigStatus::Disabled;
    }
    let Some(path) = global_config_path() else {
        return GlobalConfigStatus::NotFound { path: None };
    };
    if !path.exists() {
        return GlobalConfigStatus::NotFound { path: Some(path) };
    }
    match VeripiiConfig::from_file(&path) {
        Ok(cfg) => {
            if let Err(err) = crate::commands::validate_rules(&cfg) {
                GlobalConfigStatus::Invalid { path, error: err }
            } else {
                GlobalConfigStatus::Valid {
                    path,
                    exclude_count: cfg.scan.exclude_paths.len(),
                }
            }
        }
        Err(err) => GlobalConfigStatus::Invalid {
            path,
            error: err.to_string(),
        },
    }
}

fn ensure_safe_config_target(path: &Path) -> Result<Option<std::fs::Permissions>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "'{}' is a symlink; refusing to overwrite",
                    path.display()
                ));
            }
            if meta.is_dir() || !meta.file_type().is_file() {
                return Err(format!("'{}' is not a regular file", path.display()));
            }
            Ok(Some(meta.permissions()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot inspect '{}': {e}", path.display())),
    }
}

fn write_validated_config_table(
    path: &Path,
    table: &toml::map::Map<String, toml::Value>,
    existing_perms: Option<std::fs::Permissions>,
) -> Result<(), String> {
    let rendered = toml::to_string_pretty(table)
        .map_err(|e| format!("failed to serialize global config TOML: {e}"))?;
    let cfg = VeripiiConfig::from_toml_str(&rendered)
        .map_err(|e| format!("generated invalid global config TOML: {e}"))?;
    crate::commands::validate_rules(&cfg)?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .map_err(|e| format!("cannot create directory '{}': {e}", parent.display()))?;
    }

    fs_atomic::write_bytes(path, rendered.as_bytes(), OverwritePolicy::Force)
        .map_err(|e| e.to_string())?;

    if let Some(perms) = existing_perms {
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("cannot restore permissions on '{}': {e}", path.display()))?;
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot set permissions on '{}': {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Appends `pattern` to `scan.exclude_paths` in `path` (creating the file if
/// missing). Returns `Ok(true)` if added, `Ok(false)` if already present.
pub(crate) fn append_exclude_path(path: &Path, pattern: &str) -> Result<bool, String> {
    let existing_perms = ensure_safe_config_target(path)?;
    let existing_str = match existing_perms {
        Some(_) => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
        None => String::new(),
    };

    let mut root: toml::map::Map<String, toml::Value> = if existing_str.trim().is_empty() {
        toml::map::Map::new()
    } else {
        toml::from_str(&existing_str)
            .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?
    };

    let scan_entry = root
        .entry("scan")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let scan_table = scan_entry
        .as_table_mut()
        .ok_or_else(|| format!("'scan' in '{}' must be a TOML table", path.display()))?;

    let excludes_entry = scan_table
        .entry("exclude_paths")
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let excludes_arr = excludes_entry.as_array_mut().ok_or_else(|| {
        format!(
            "'scan.exclude_paths' in '{}' must be an array",
            path.display()
        )
    })?;

    if excludes_arr.iter().any(|v| v.as_str() == Some(pattern)) {
        return Ok(false);
    }
    excludes_arr.push(toml::Value::String(pattern.to_string()));

    write_validated_config_table(path, &root, existing_perms)?;
    Ok(true)
}

/// Removes `pattern` from `scan.exclude_paths` in `path`.
/// Returns `Ok(true)` if removed, `Ok(false)` if not found.
pub(crate) fn remove_exclude_path(path: &Path, pattern: &str) -> Result<bool, String> {
    let existing_perms = ensure_safe_config_target(path)?;
    if existing_perms.is_none() {
        return Ok(false);
    }
    let existing_str = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if existing_str.trim().is_empty() {
        return Ok(false);
    }
    let mut root: toml::map::Map<String, toml::Value> = toml::from_str(&existing_str)
        .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
    let Some(scan_table) = root.get_mut("scan").and_then(|v| v.as_table_mut()) else {
        return Ok(false);
    };
    let Some(excludes_arr) = scan_table
        .get_mut("exclude_paths")
        .and_then(|v| v.as_array_mut())
    else {
        return Ok(false);
    };

    let before = excludes_arr.len();
    excludes_arr.retain(|v| v.as_str() != Some(pattern));
    if excludes_arr.len() == before {
        return Ok(false);
    }

    write_validated_config_table(path, &root, existing_perms)?;
    Ok(true)
}

/// Loads the [`veripii_core::BaselineKey`] required by `allowlist.value_hashes`
/// (fail-closed if hashes are present without a key ID or matching secret).
pub(crate) fn load_allowlist_key(
    allowlist: &veripii_rules::config::AllowlistSection,
) -> Result<Option<veripii_core::BaselineKey>, String> {
    if allowlist.value_hashes.is_empty() {
        return Ok(None);
    }
    let kid = allowlist
        .key_id
        .as_deref()
        .ok_or_else(|| "allowlist.value_hashes requires allowlist.key_id to be set".to_string())?;
    crate::baseline_key::find_key(kid).map(Some)
}

/// Reads `allowlist.key_id` from `path` if the file exists and defines it.
pub(crate) fn read_allowlist_key_id(path: &Path) -> Result<Option<String>, String> {
    let existing_perms = ensure_safe_config_target(path)?;
    if existing_perms.is_none() {
        return Ok(None);
    }
    let existing_str = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if existing_str.trim().is_empty() {
        return Ok(None);
    }
    let cfg = VeripiiConfig::from_toml_str(&existing_str)
        .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
    Ok(cfg.allowlist.key_id)
}

/// Appends `hash` (and sets `key_id` if unset) to `allowlist` in `path`
/// (creating the file if missing). Returns `Ok(true)` if added, `Ok(false)`
/// if already present.
pub(crate) fn append_allowlist_hash(path: &Path, key_id: &str, hash: &str) -> Result<bool, String> {
    let existing_perms = ensure_safe_config_target(path)?;
    let existing_str = match existing_perms {
        Some(_) => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
        None => String::new(),
    };

    let mut root: toml::map::Map<String, toml::Value> = if existing_str.trim().is_empty() {
        toml::map::Map::new()
    } else {
        toml::from_str(&existing_str)
            .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?
    };

    let allow_entry = root
        .entry("allowlist")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let allow_table = allow_entry
        .as_table_mut()
        .ok_or_else(|| format!("'allowlist' in '{}' must be a TOML table", path.display()))?;

    match allow_table.get("key_id") {
        Some(existing) => {
            if existing.as_str() != Some(key_id) {
                return Err(format!(
                    "conflicting 'allowlist.key_id' in '{}'",
                    path.display()
                ));
            }
        }
        None => {
            allow_table.insert(
                "key_id".to_string(),
                toml::Value::String(key_id.to_string()),
            );
        }
    }

    let hashes_entry = allow_table
        .entry("value_hashes")
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let hashes_arr = hashes_entry.as_array_mut().ok_or_else(|| {
        format!(
            "'allowlist.value_hashes' in '{}' must be an array",
            path.display()
        )
    })?;

    if hashes_arr.iter().any(|v| v.as_str() == Some(hash)) {
        return Ok(false);
    }
    hashes_arr.push(toml::Value::String(hash.to_string()));

    write_validated_config_table(path, &root, existing_perms)?;
    Ok(true)
}

/// Removes `hash` from `allowlist.value_hashes` in `path`.
/// Returns `Ok(true)` if removed, `Ok(false)` if not found.
pub(crate) fn remove_allowlist_hash(path: &Path, hash: &str) -> Result<bool, String> {
    let existing_perms = ensure_safe_config_target(path)?;
    if existing_perms.is_none() {
        return Ok(false);
    }
    let existing_str = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if existing_str.trim().is_empty() {
        return Ok(false);
    }
    let mut root: toml::map::Map<String, toml::Value> = toml::from_str(&existing_str)
        .map_err(|e| format!("invalid TOML in '{}': {e}", path.display()))?;
    let Some(allow_table) = root.get_mut("allowlist").and_then(|v| v.as_table_mut()) else {
        return Ok(false);
    };
    let Some(hashes_arr) = allow_table
        .get_mut("value_hashes")
        .and_then(|v| v.as_array_mut())
    else {
        return Ok(false);
    };

    let before = hashes_arr.len();
    hashes_arr.retain(|v| v.as_str() != Some(hash));
    if hashes_arr.len() == before {
        return Ok(false);
    }

    write_validated_config_table(path, &root, existing_perms)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_configs_combines_lists_and_overrides_scalars() {
        let global = VeripiiConfig::from_toml_str(
            r#"
[scan]
interactive = false
warn_exit_code = true
exclude_paths = ["/a/**", "/shared/**"]

[allowlist]
synthetic_values = ["global@example.com"]
"#,
        )
        .unwrap();

        let project = VeripiiConfig::from_toml_str(
            r#"
[scan]
interactive = true
exclude_paths = ["/shared/**", "/b/**"]

[allowlist]
synthetic_values = ["global@example.com", "proj@example.com"]
"#,
        )
        .unwrap();

        let merged = merge_configs(global, project).unwrap();
        assert_eq!(merged.scan.interactive, Some(true));
        assert_eq!(merged.scan.warn_exit_code, Some(true));
        assert_eq!(
            merged.scan.exclude_paths,
            vec!["/a/**", "/shared/**", "/b/**"]
        );
        assert_eq!(
            merged.allowlist.synthetic_values,
            vec!["global@example.com", "proj@example.com"]
        );
    }

    #[test]
    fn project_rules_and_categories_override_global_ids() {
        let global = VeripiiConfig::from_toml_str(
            r#"
[categories.local]
display_name = "Global"
[[rules]]
id = "custom.dup"
category = "contact"
pattern = "abc"
"#,
        )
        .unwrap();
        let project = VeripiiConfig::from_toml_str(
            r#"
[[rules]]
id = "custom.dup"
category = "contact"
pattern = "def"
[categories.local]
display_name = "Project"
"#,
        )
        .unwrap();
        let merged = merge_configs(global, project).unwrap();
        assert_eq!(merged.rules.len(), 1);
        assert_eq!(merged.rules[0].pattern, "def");
        assert_eq!(merged.categories["local"].display_name, "Project");
        crate::commands::validate_rules(&merged).unwrap();
    }

    #[test]
    fn rejects_duplicates_within_either_layer_even_when_shadowed() {
        let single = r#"[[rules]]
id = "custom.dup"
category = "contact"
pattern = "abc"
"#;
        let parse = |n| VeripiiConfig::from_toml_str(&single.repeat(n)).unwrap();
        for (g, p) in [(2, 1), (1, 2)] {
            let err = merge_configs(parse(g), parse(p)).unwrap_err();
            assert!(err.contains("duplicate rule id 'custom.dup'"), "{err}");
        }
    }

    #[test]
    fn append_and_remove_exclude_path_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("veripii").join("config.toml");

        assert!(append_exclude_path(&cfg_path, "/tmp/secret.txt").unwrap());
        assert!(!append_exclude_path(&cfg_path, "/tmp/secret.txt").unwrap());

        let loaded = VeripiiConfig::from_file(&cfg_path).unwrap();
        assert_eq!(loaded.scan.exclude_paths, vec!["/tmp/secret.txt"]);

        assert!(remove_exclude_path(&cfg_path, "/tmp/secret.txt").unwrap());
        assert!(!remove_exclude_path(&cfg_path, "/tmp/secret.txt").unwrap());
        let loaded2 = VeripiiConfig::from_file(&cfg_path).unwrap();
        assert!(loaded2.scan.exclude_paths.is_empty());
    }

    #[test]
    fn merge_configs_overrides_scan_theme() {
        let global = VeripiiConfig::from_toml_str("[scan]\ntheme = \"dark\"\n").unwrap();
        let project = VeripiiConfig::from_toml_str("[scan]\ntheme = \"light\"\n").unwrap();
        let merged = merge_configs(global, project).unwrap();
        assert_eq!(merged.scan.theme.as_deref(), Some("light"));

        let global2 = VeripiiConfig::from_toml_str("[scan]\ntheme = \"light\"\n").unwrap();
        let project2 = VeripiiConfig::from_toml_str("[scan]\n").unwrap();
        let merged2 = merge_configs(global2, project2).unwrap();
        assert_eq!(merged2.scan.theme.as_deref(), Some("light"));
    }

    #[test]
    fn append_and_remove_allowlist_hash_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("veripii").join("config.toml");
        let kid = "0123456789abcdef";
        let hash = "a".repeat(64);

        assert!(append_allowlist_hash(&cfg_path, kid, &hash).unwrap());
        assert!(!append_allowlist_hash(&cfg_path, kid, &hash).unwrap());

        let loaded = VeripiiConfig::from_file(&cfg_path).unwrap();
        assert_eq!(loaded.allowlist.key_id.as_deref(), Some(kid));
        assert_eq!(loaded.allowlist.value_hashes, vec![hash.clone()]);

        assert!(remove_allowlist_hash(&cfg_path, &hash).unwrap());
        assert!(!remove_allowlist_hash(&cfg_path, &hash).unwrap());
        let loaded2 = VeripiiConfig::from_file(&cfg_path).unwrap();
        assert!(loaded2.allowlist.value_hashes.is_empty());
    }
}
