//! Where the key of a baseline comes from: `VERIPII_FINGERPRINT_KEY`, or a
//! file in the user's config directory named after the key id in the baseline.

use std::io::Write;
use std::path::{Path, PathBuf};

use veripii_core::{BASELINE_KEY_MIN_LEN, BaselineFile, BaselineKey, generate_baseline_secret};

use crate::agent_hook::home_dir;

pub(crate) const BASELINE_KEY_VAR: &str = "VERIPII_FINGERPRINT_KEY";

/// The key a baseline is about to be written with.
pub(crate) struct WriteKey {
    pub(crate) key: BaselineKey,
    /// A secret generated for this run, to be stored once the scan succeeds.
    new_secret: Option<String>,
}

/// `$XDG_CONFIG_HOME/veripii/keys`, else `%APPDATA%` on Windows, else `~/.config`.
fn key_dir() -> Option<PathBuf> {
    let env_dir = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    env_dir("XDG_CONFIG_HOME")
        .or_else(|| cfg!(windows).then(|| env_dir("APPDATA")).flatten())
        .or_else(|| home_dir().map(|home| home.join(".config")))
        .map(|config| config.join("veripii").join("keys"))
}

fn env_secret() -> Option<String> {
    std::env::var(BASELINE_KEY_VAR)
        .ok()
        .filter(|s| !s.is_empty())
}

/// The key with this id. `key_id` comes from a validated [`BaselineFile`], so
/// it is safe as a file name.
pub(crate) fn find_key(key_id: &str) -> Result<BaselineKey, String> {
    let matching = |secret: &str| {
        BaselineKey::from_secret(secret)
            .ok()
            .filter(|key| key.key_id() == key_id)
    };
    let from_env = env_secret();
    if let Some(key) = from_env.as_deref().and_then(matching) {
        return Ok(key);
    }
    let path = key_dir().map(|dir| dir.join(format!("{key_id}.key")));
    if let Some(key) = path
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|secret| matching(secret.trim()))
    {
        return Ok(key);
    }
    let place = path.map_or_else(String::new, |p| {
        format!(" or put the key in '{}'", p.display())
    });
    let other = if from_env.is_some() {
        format!(" ({BASELINE_KEY_VAR} is set to a different key)")
    } else {
        String::new()
    };
    Err(format!(
        "no key for this baseline (key id {key_id}): set {BASELINE_KEY_VAR}{place}{other}"
    ))
}

/// An existing baseline is only rewritten with its own key, so that one user
/// cannot re-key a shared file by accident. A new one takes the key from the
/// environment, or gets a generated one.
pub(crate) fn key_for_writing(path: &Path) -> Result<WriteKey, String> {
    BaselineFile::check_target(path).map_err(|err| err.to_string())?;
    if std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0) {
        let existing = BaselineFile::load(path).map_err(|err| {
            format!("{err}; delete the file to write a new baseline in its place")
        })?;
        return Ok(WriteKey {
            key: find_key(&existing.key_id)?,
            new_secret: None,
        });
    }
    let (secret, new_secret) = match env_secret() {
        Some(secret) => (secret, None),
        None => {
            let secret = generate_baseline_secret();
            (secret.clone(), Some(secret))
        }
    };
    let key = BaselineKey::from_secret(&secret).map_err(|_| {
        format!("{BASELINE_KEY_VAR} must be at least {BASELINE_KEY_MIN_LEN} characters")
    })?;
    Ok(WriteKey { key, new_secret })
}

/// Resolves or creates a [`WriteKey`] for `allowlist.value_hashes` in global
/// config. When `existing_key_id` is `Some`, loads that exact key; otherwise
/// reads `VERIPII_FINGERPRINT_KEY` or generates a new random secret.
pub(crate) fn allowlist_write_key(existing_key_id: Option<&str>) -> Result<WriteKey, String> {
    if let Some(kid) = existing_key_id {
        return Ok(WriteKey {
            key: find_key(kid)?,
            new_secret: None,
        });
    }
    let (secret, new_secret) = match env_secret() {
        Some(secret) => (secret, None),
        None => {
            let secret = generate_baseline_secret();
            (secret.clone(), Some(secret))
        }
    };
    let key = BaselineKey::from_secret(&secret).map_err(|_| {
        format!("{BASELINE_KEY_VAR} must be at least {BASELINE_KEY_MIN_LEN} characters")
    })?;
    Ok(WriteKey { key, new_secret })
}

/// Stores a generated secret, readable by its owner only. Returns its path, or
/// `None` when the key was not generated here.
pub(crate) fn store_new_key(write_key: &WriteKey) -> Result<Option<PathBuf>, String> {
    let Some(secret) = write_key.new_secret.as_deref() else {
        return Ok(None);
    };
    let dir = key_dir()
        .ok_or_else(|| format!("no home directory to keep a new key in: set {BASELINE_KEY_VAR}"))?;
    let path = dir.join(format!("{}.key", write_key.key.key_id()));
    let store = || -> std::io::Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            options.mode(0o600);
        }
        builder.create(&dir)?;
        let mut file = options.open(&path)?;
        writeln!(file, "{secret}")?;
        file.sync_all()
    };
    store().map_err(|err| format!("cannot store the key in '{}': {err}", path.display()))?;
    Ok(Some(path))
}
