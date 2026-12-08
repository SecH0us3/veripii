//! Locates the `veripii` CLI.
//!
//! The current directory is deliberately never searched: the app may be started
//! from inside an untrusted checkout that ships its own `target/release/veripii`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// SHA-256 of the scanner shipped in this installer, set by `bundle.sh`.
const PINNED_SHA256: Option<&str> = option_env!("VERIPII_SIDECAR_SHA256");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Trust {
    /// The bundled scanner, checked against the pinned hash.
    Bundled,
    /// A path the person entered in an installed app. Not checked.
    Custom,
    /// A build from source, which has nothing to check against.
    Unpinned,
}

fn sidecar_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(cli_exe_name()))
}

fn sha256_hex(path: &Path) -> std::io::Result<String> {
    Ok(Sha256::digest(std::fs::read(path)?)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// The program to execute for the path in the UI. Call before every execution.
pub(crate) fn resolve(binary: &str) -> Result<(String, Trust), String> {
    resolve_with(binary.trim(), PINNED_SHA256, sidecar_path())
}

fn resolve_with(
    binary: &str,
    pin: Option<&str>,
    sidecar: Option<PathBuf>,
) -> Result<(String, Trust), String> {
    let Some(pin) = pin else {
        let bin = if binary.is_empty() {
            discover_binary()
        } else {
            binary.to_string()
        };
        return Ok((bin, Trust::Unpinned));
    };
    let sidecar = sidecar.ok_or("cannot locate the bundled scanner")?;
    let path = if binary.is_empty() {
        sidecar.clone()
    } else {
        PathBuf::from(binary)
    };
    // A bare name would let PATH decide what runs.
    if !path.is_absolute() {
        return Err("Enter the full path of the scanner, or clear the field.".to_string());
    }
    let shown = path.to_string_lossy().into_owned();
    let is_sidecar = path == sidecar
        || matches!(
            (path.canonicalize(), sidecar.canonicalize()),
            (Ok(a), Ok(b)) if a == b
        );
    if !is_sidecar {
        return Ok((shown, Trust::Custom));
    }
    match sha256_hex(&path) {
        Ok(hash) if hash.eq_ignore_ascii_case(pin) => Ok((shown, Trust::Bundled)),
        _ => Err(
            "The bundled scanner is missing or was modified. It was not run. Reinstall the app."
                .to_string(),
        ),
    }
}

pub(crate) fn cli_exe_name() -> &'static str {
    if cfg!(windows) {
        "veripii.exe"
    } else {
        "veripii"
    }
}

/// Candidates in priority order. `repo_root` is the source checkout the app was
/// built from, and is passed by debug builds only.
fn candidates(
    env_bin: Option<&str>,
    exe_dir: Option<&Path>,
    repo_root: Option<&Path>,
) -> Vec<String> {
    let exe_name = cli_exe_name();
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(env_bin) = env_bin.map(str::trim).filter(|s| !s.is_empty()) {
        files.push(PathBuf::from(env_bin));
    }
    if let Some(dir) = exe_dir {
        files.push(dir.join(exe_name));
    }
    if let Some(root) = repo_root {
        for profile in ["release", "debug"] {
            files.push(root.join("target").join(profile).join(exe_name));
        }
    }
    let mut out: Vec<String> = files
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    out.push("veripii".to_string());
    out
}

fn first_working(candidates: Vec<String>, works: impl Fn(&str) -> bool) -> String {
    candidates
        .into_iter()
        .find(|c| works(c))
        .unwrap_or_else(|| "veripii".to_string())
}

fn answers_as_veripii(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.starts_with(b"veripii "))
}

pub(crate) fn discover_binary() -> String {
    // An installed app starts with its own scanner only: no env, no PATH.
    if PINNED_SHA256.is_some()
        && let Some(sidecar) = sidecar_path()
    {
        return sidecar.to_string_lossy().into_owned();
    }
    let env_bin = std::env::var("VERIPII_BIN").ok();
    let current_exe = std::env::current_exe().ok();
    let repo_root = cfg!(debug_assertions)
        .then(|| Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2))
        .flatten();
    first_working(
        candidates(
            env_bin.as_deref(),
            current_exe.as_deref().and_then(Path::parent),
            repo_root,
        ),
        answers_as_veripii,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_build_runs_only_an_unmodified_sidecar_unless_told_otherwise() {
        let tmp = tempfile::tempdir().unwrap();
        let sidecar = tmp.path().join(cli_exe_name());
        let other = tmp.path().join("other");
        std::fs::write(&sidecar, b"abc").unwrap();
        std::fs::write(&other, b"abc").unwrap();
        // SHA-256 of "abc".
        let pin = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let run = |bin: &str| resolve_with(bin, Some(pin), Some(sidecar.clone()));

        assert_eq!(run("").unwrap().1, Trust::Bundled);
        assert_eq!(run(sidecar.to_str().unwrap()).unwrap().1, Trust::Bundled);
        assert_eq!(run(other.to_str().unwrap()).unwrap().1, Trust::Custom);
        assert!(run("veripii").is_err());

        std::fs::write(&sidecar, b"evil").unwrap();
        assert!(run("").is_err());
        std::fs::remove_file(&sidecar).unwrap();
        assert!(run("").is_err());
    }

    #[test]
    fn order_is_env_sibling_repo_path_and_first_working_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let env_bin = tmp.path().join("from-env");
        let sibling_dir = tmp.path().join("app");
        let repo = tmp.path().join("repo");
        let sibling = sibling_dir.join(cli_exe_name());
        let built = repo.join("target/release").join(cli_exe_name());
        for file in [&env_bin, &sibling, &built] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"x").unwrap();
        }
        let s = |p: &Path| p.to_string_lossy().into_owned();

        let all = candidates(env_bin.to_str(), Some(&sibling_dir), Some(&repo));
        assert_eq!(all[..2], [s(&env_bin), s(&sibling)]);
        assert_eq!(all.last().unwrap(), "veripii");
        assert_eq!(first_working(all.clone(), |_| true), s(&env_bin));
        assert_eq!(first_working(all, |c| c != s(&env_bin)), s(&sibling));

        // A release build passes no repo root, so nothing under target/ is used.
        assert_eq!(candidates(None, None, None), ["veripii"]);
    }
}
