//! Credentials for a registry, and the `WWW-Authenticate` challenge.
//!
//! Credentials are never taken from the command line, where other users
//! can see them in the process list. They come from, in this order:
//! 1. `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`): an `auth`
//!    entry for the registry, or the credential helper it names;
//! 2. `GITHUB_TOKEN` for `ghcr.io`;
//! 3. `CI_REGISTRY_USER` and `CI_REGISTRY_PASSWORD`, or `CI_JOB_TOKEN`, for
//!    the GitLab registry named by `CI_REGISTRY`.
//!
//! Secrets are kept in wiped buffers and are never part of an error message.

use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::reference::Reference;

/// Reads an environment variable. Tests pass their own.
pub type EnvFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub fn process_env() -> EnvFn {
    Arc::new(|key| std::env::var(key).ok().filter(|v| !v.is_empty()))
}

/// The largest `config.json` or credential helper answer read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

pub struct Credentials {
    pub user: String,
    pub secret: Zeroizing<String>,
    /// Where they came from, for error messages: never the values.
    pub origin: &'static str,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// `Basic base64(user:secret)`.
    pub fn basic(&self) -> Zeroizing<String> {
        let pair = Zeroizing::new(format!("{}:{}", self.user, self.secret.as_str()));
        Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes())))
    }
}

/// Credentials for the registry of `reference`, if any are configured.
pub fn lookup(reference: &Reference, env: &EnvFn) -> Option<Credentials> {
    docker_config(reference, env)
        .or_else(|| github(reference, env))
        .or_else(|| gitlab(reference, env))
}

fn github(reference: &Reference, env: &EnvFn) -> Option<Credentials> {
    if !reference.registry.eq_ignore_ascii_case("ghcr.io") {
        return None;
    }
    let token = env("GITHUB_TOKEN")?;
    Some(Credentials {
        // ghcr.io checks the token, not the user name.
        user: env("GITHUB_ACTOR").unwrap_or_else(|| "veripii".to_string()),
        secret: Zeroizing::new(token),
        origin: "GITHUB_TOKEN",
    })
}

fn gitlab(reference: &Reference, env: &EnvFn) -> Option<Credentials> {
    let registry = env("CI_REGISTRY")?;
    if !registry.eq_ignore_ascii_case(&reference.registry) {
        return None;
    }
    if let (Some(user), Some(password)) = (env("CI_REGISTRY_USER"), env("CI_REGISTRY_PASSWORD")) {
        return Some(Credentials {
            user,
            secret: Zeroizing::new(password),
            origin: "CI_REGISTRY_USER and CI_REGISTRY_PASSWORD",
        });
    }
    env("CI_JOB_TOKEN").map(|token| Credentials {
        user: "gitlab-ci-token".to_string(),
        secret: Zeroizing::new(token),
        origin: "CI_JOB_TOKEN",
    })
}

fn config_path(env: &EnvFn) -> Option<PathBuf> {
    if let Some(dir) = env("DOCKER_CONFIG") {
        return Some(PathBuf::from(dir).join("config.json"));
    }
    let home = env("HOME").or_else(|| env("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".docker").join("config.json"))
}

/// The names a registry can have as a key of `auths` or `credHelpers`.
fn keys_match(key: &str, reference: &Reference) -> bool {
    let key = key
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = key
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if reference.is_docker_hub() {
        matches!(
            host.as_str(),
            "docker.io" | "index.docker.io" | "registry-1.docker.io"
        )
    } else {
        host == reference.registry.to_ascii_lowercase()
    }
}

fn docker_config(reference: &Reference, env: &EnvFn) -> Option<Credentials> {
    let path = config_path(env)?;
    let file = std::fs::File::open(path).ok()?;
    let mut text = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_BYTES).read_to_end(&mut text).ok()?;
    let config: Value = serde_json::from_slice(&text).ok()?;
    let from_auths = config["auths"].as_object().and_then(|auths| {
        auths
            .iter()
            .filter(|(key, _)| keys_match(key, reference))
            .find_map(|(_, entry)| auth_entry(entry))
    });
    if from_auths.is_some() {
        return from_auths;
    }
    let helper = config["credHelpers"]
        .as_object()
        .and_then(|helpers| {
            helpers
                .iter()
                .find(|(key, _)| keys_match(key, reference))
                .and_then(|(_, helper)| helper.as_str())
        })
        .or_else(|| config["credsStore"].as_str())?;
    credential_helper(helper, reference)
}

/// `{"auth": base64("user:password")}` or `{"username", "password"}`.
fn auth_entry(entry: &Value) -> Option<Credentials> {
    if let Some(encoded) = entry["auth"].as_str().filter(|a| !a.is_empty()) {
        let decoded = Zeroizing::new(STANDARD.decode(encoded).ok()?);
        let text = std::str::from_utf8(&decoded).ok()?;
        let (user, secret) = text.split_once(':')?;
        if user.is_empty() || secret.is_empty() {
            return None;
        }
        return Some(Credentials {
            user: user.to_string(),
            secret: Zeroizing::new(secret.to_string()),
            origin: "docker config.json",
        });
    }
    let user = entry["username"].as_str().filter(|u| !u.is_empty())?;
    let secret = entry["password"].as_str().filter(|p| !p.is_empty())?;
    Some(Credentials {
        user: user.to_string(),
        secret: Zeroizing::new(secret.to_string()),
        origin: "docker config.json",
    })
}

enum HelperOutput {
    Ok(Zeroizing<Vec<u8>>),
    Failed,
    TimedOut,
}

fn run_helper_with_timeout(
    mut child: std::process::Child,
    input: &[u8],
    timeout: std::time::Duration,
) -> HelperOutput {
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return HelperOutput::Failed;
    };
    let (tx, rx) = std::sync::mpsc::channel();
    // Detached reader thread: if a grandchild keeps stdout open past the deadline,
    // we return `TimedOut` at the deadline without blocking on `join()`.
    std::thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::new());
        let _ = stdout.take(MAX_CONFIG_BYTES).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return HelperOutput::TimedOut;
                }
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return HelperOutput::Failed;
            }
        }
    };
    if !status.success() {
        return HelperOutput::Failed;
    }
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(buf) => HelperOutput::Ok(buf),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => HelperOutput::TimedOut,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => HelperOutput::Failed,
    }
}

/// Runs `docker-credential-<helper> get`, as `docker pull` does.
fn credential_helper(helper: &str, reference: &Reference) -> Option<Credentials> {
    // A plain name: the program is looked up on PATH, never a path.
    if helper.is_empty()
        || !helper
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let server = if reference.is_docker_hub() {
        "https://index.docker.io/v1/".to_string()
    } else {
        reference.registry.clone()
    };
    let child = Command::new(format!("docker-credential-{helper}"))
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    const HELPER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    let answer = match run_helper_with_timeout(child, server.as_bytes(), HELPER_TIMEOUT) {
        HelperOutput::Ok(buf) => buf,
        HelperOutput::TimedOut => {
            eprintln!(
                "veripii: docker-credential-{helper} timed out after {}s; continuing without its credentials",
                HELPER_TIMEOUT.as_secs()
            );
            return None;
        }
        HelperOutput::Failed => return None,
    };
    let value: Value = serde_json::from_slice(&answer).ok()?;
    let user = value["Username"].as_str().filter(|u| !u.is_empty())?;
    let secret = value["Secret"].as_str().filter(|s| !s.is_empty())?;
    // An identity token is exchanged differently; not supported.
    if user == "<token>" {
        return None;
    }
    Some(Credentials {
        user: user.to_string(),
        secret: Zeroizing::new(secret.to_string()),
        origin: "docker credential helper",
    })
}

/// The scheme and parameters of a `WWW-Authenticate` header.
#[derive(Debug, PartialEq, Eq)]
pub struct Challenge {
    /// Lowercase: `bearer` or `basic`.
    pub scheme: String,
    pub params: Vec<(String, String)>,
}

impl Challenge {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// `Bearer realm="https://…",service="…",scope="…"`. Only the first
/// challenge of a header is read.
pub fn parse_challenge(header: &str) -> Option<Challenge> {
    let header = header.trim();
    let (scheme, mut rest) = match header.split_once(char::is_whitespace) {
        Some((scheme, rest)) => (scheme, rest.trim_start()),
        None => (header, ""),
    };
    if scheme.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    while !rest.is_empty() {
        let Some((key, after)) = rest.split_once('=') else {
            if params.is_empty() {
                return None;
            }
            break;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            if params.is_empty() {
                return None;
            }
            break;
        }
        let key = key.to_string();
        let after = after.trim_start();
        let (value, after) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => value.push(chars.next()?.1),
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => value.push(c),
                }
            }
            (value, &quoted[end?..])
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_string(), &after[end..])
        };
        params.push((key, value));
        rest = after.trim_start();
        match rest.strip_prefix(',') {
            Some(next) => rest = next.trim_start(),
            None if rest.is_empty() => {}
            // Another challenge follows: stop at the first one.
            None => break,
        }
    }
    Some(Challenge {
        scheme: scheme.to_ascii_lowercase(),
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> EnvFn {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Arc::new(move |key| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()))
    }

    fn reference(text: &str) -> Reference {
        Reference::parse(text).unwrap()
    }

    #[test]
    fn challenges_are_parsed() {
        let c = parse_challenge(
            r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:org/app:pull""#,
        )
        .unwrap();
        assert_eq!(c.scheme, "bearer");
        assert_eq!(c.param("realm"), Some("https://ghcr.io/token"));
        assert_eq!(c.param("service"), Some("ghcr.io"));
        assert_eq!(c.param("scope"), Some("repository:org/app:pull"));
        let c = parse_challenge(r#"Basic realm="Registry \"x\"""#).unwrap();
        assert_eq!(c.scheme, "basic");
        assert_eq!(c.param("realm"), Some(r#"Registry "x""#));
        assert_eq!(parse_challenge("Basic").unwrap().params, vec![]);
        assert!(parse_challenge(r#"Bearer realm="unterminated"#).is_none());
    }

    #[test]
    fn github_token_is_for_ghcr_only() {
        let e = env(&[("GITHUB_TOKEN", "t"), ("GITHUB_ACTOR", "octo")]);
        let c = lookup(&reference("ghcr.io/org/app"), &e).unwrap();
        assert_eq!((c.user.as_str(), c.secret.as_str()), ("octo", "t"));
        assert!(lookup(&reference("docker.io/org/app"), &e).is_none());
        assert!(lookup(&reference("ghcr.io.evil.example/org/app"), &e).is_none());
    }

    #[test]
    fn gitlab_credentials_are_for_ci_registry_only() {
        let e = env(&[
            ("CI_REGISTRY", "registry.gitlab.com"),
            ("CI_REGISTRY_USER", "gitlab-ci-token"),
            ("CI_REGISTRY_PASSWORD", "p"),
            ("CI_JOB_TOKEN", "j"),
        ]);
        let c = lookup(&reference("registry.gitlab.com/g/app"), &e).unwrap();
        assert_eq!(c.secret.as_str(), "p");
        assert!(lookup(&reference("ghcr.io/g/app"), &e).is_none());
        let e = env(&[
            ("CI_REGISTRY", "gitlab.example.com:5050"),
            ("CI_JOB_TOKEN", "j"),
        ]);
        let c = lookup(&reference("gitlab.example.com:5050/g/app"), &e).unwrap();
        assert_eq!(
            (c.user.as_str(), c.secret.as_str()),
            ("gitlab-ci-token", "j")
        );
    }

    #[test]
    fn docker_config_auths() {
        let dir = tempfile::tempdir().unwrap();
        let auth = STANDARD.encode("me:secret");
        std::fs::write(
            dir.path().join("config.json"),
            format!(
                r#"{{"auths": {{"https://index.docker.io/v1/": {{"auth": "{auth}"}},
                    "registry.example.com": {{"username": "u", "password": "p"}}}}}}"#
            ),
        )
        .unwrap();
        let e = env(&[
            ("DOCKER_CONFIG", dir.path().to_str().unwrap()),
            ("GITHUB_TOKEN", "t"),
        ]);
        let c = lookup(&reference("alpine"), &e).unwrap();
        assert_eq!((c.user.as_str(), c.secret.as_str()), ("me", "secret"));
        let c = lookup(&reference("registry.example.com/a/b"), &e).unwrap();
        assert_eq!((c.user.as_str(), c.secret.as_str()), ("u", "p"));
        // Not in the file: the environment is next.
        let c = lookup(&reference("ghcr.io/a/b"), &e).unwrap();
        assert_eq!(c.origin, "GITHUB_TOKEN");
        assert!(lookup(&reference("quay.io/a/b"), &e).is_none());
    }

    #[test]
    fn credentials_do_not_print_secrets() {
        let c = Credentials {
            user: "u".to_string(),
            secret: Zeroizing::new("hunter2".to_string()),
            origin: "test",
        };
        assert!(!format!("{c:?}").contains("hunter2"));
        assert_eq!(
            c.basic().as_str(),
            format!("Basic {}", STANDARD.encode("u:hunter2"))
        );
    }

    #[test]
    fn parse_challenge_stops_at_second_challenge() {
        let c1 = parse_challenge(r#"Bearer realm="https://auth.example/token",service="s", Basic"#)
            .expect("must parse first challenge when second has no params");
        assert_eq!(c1.scheme, "bearer");
        assert_eq!(c1.param("realm"), Some("https://auth.example/token"));
        assert_eq!(c1.param("service"), Some("s"));

        let c2 =
            parse_challenge(r#"Bearer realm="https://auth.example/token", Basic realm="other""#)
                .expect("must parse first challenge when second has params");
        assert_eq!(c2.scheme, "bearer");
        assert_eq!(c2.param("realm"), Some("https://auth.example/token"));
        assert_eq!(c2.params.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn helper_timeout_handles_closed_stdout_hang_and_grandchild_holding_stdout() {
        let timeout = std::time::Duration::from_millis(250);

        // Case 1: helper closes stdout immediately and stays alive.
        let child1 = Command::new("sh")
            .args(["-c", "exec 1>&-; sleep 10"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started1 = std::time::Instant::now();
        assert!(matches!(
            run_helper_with_timeout(child1, b"reg", timeout),
            HelperOutput::TimedOut
        ));
        assert!(
            started1.elapsed() < std::time::Duration::from_secs(2),
            "helper that closes stdout and sleeps must time out"
        );

        // Case 2: helper exits immediately while a grandchild keeps stdout open.
        let child2 = Command::new("sh")
            .args(["-c", "sleep 2 & exit 0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started2 = std::time::Instant::now();
        assert!(matches!(
            run_helper_with_timeout(child2, b"reg", timeout),
            HelperOutput::TimedOut
        ));
        assert!(
            started2.elapsed() < std::time::Duration::from_secs(1),
            "grandchild holding stdout open must not block past timeout"
        );
    }
}
