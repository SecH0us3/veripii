use std::path::PathBuf;

use serde::Deserialize;
use veripii_core::{GitDiffMode, ScanUnit, Source, SourceError};

use crate::git::GitDiffSource;

#[derive(Debug, Deserialize)]
struct GithubEvent {
    pull_request: Option<GithubPullRequest>,
    before: Option<String>,
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubPullRequest {
    base: GithubSha,
    head: GithubSha,
}

#[derive(Debug, Deserialize)]
struct GithubSha {
    sha: String,
}

pub struct CiAutoSource {
    inner: GitDiffSource,
}

impl CiAutoSource {
    pub fn from_env(repo_path: PathBuf) -> Result<Self, SourceError> {
        let (base, head) =
            detect_ci_range_with(|k| std::env::var(k).ok(), |p| std::fs::read_to_string(p))?;
        Ok(Self {
            inner: GitDiffSource::new(repo_path, base, head, GitDiffMode::PerCommit),
        })
    }

    /// Whether archives and office files are opened (default: yes).
    pub fn extract_containers(mut self, on: bool) -> Self {
        self.inner = self.inner.extract_containers(on);
        self
    }
}

impl Source for CiAutoSource {
    fn name(&self) -> &'static str {
        "ci-auto"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        self.inner.stream()
    }
}

pub(crate) fn detect_ci_range_with<F, R>(
    env_get: F,
    read_file: R,
) -> Result<(String, String), SourceError>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> Result<String, std::io::Error>,
{
    if env_get("GITHUB_ACTIONS").as_deref() == Some("true") {
        let event_path = env_get("GITHUB_EVENT_PATH").ok_or_else(|| {
            SourceError::Config("GITHUB_ACTIONS=true, but GITHUB_EVENT_PATH is not set".to_string())
        })?;
        let raw = read_file(&event_path)?;
        let evt: GithubEvent = serde_json::from_str(&raw).map_err(|e| {
            SourceError::Config(format!("failed to parse GITHUB_EVENT_PATH JSON: {e}"))
        })?;
        if let Some(pr) = evt.pull_request {
            return Ok((pr.base.sha, pr.head.sha));
        }
        if let (Some(before), Some(after)) = (evt.before, evt.after) {
            if is_all_zeros_sha(&before) {
                return Ok((String::new(), after));
            }
            return Ok((before, after));
        }
        return Err(SourceError::Config(
            "GITHUB_EVENT_PATH does not contain pull_request or before/after SHAs".to_string(),
        ));
    }

    if env_get("GITLAB_CI").as_deref() == Some("true") {
        let head = env_get("CI_COMMIT_SHA").ok_or_else(|| {
            SourceError::Config("GITLAB_CI=true, but CI_COMMIT_SHA is not set".to_string())
        })?;
        if let Some(base) = env_get("CI_MERGE_REQUEST_DIFF_BASE_SHA")
            && !base.is_empty()
        {
            return Ok((base, head));
        }
        if let Some(before) = env_get("CI_COMMIT_BEFORE_SHA")
            && !before.is_empty()
        {
            if is_all_zeros_sha(&before) {
                return Ok((String::new(), head));
            }
            return Ok((before, head));
        }
        return Err(SourceError::Config(
            "GITLAB_CI=true, but no CI_MERGE_REQUEST_DIFF_BASE_SHA or valid CI_COMMIT_BEFORE_SHA"
                .to_string(),
        ));
    }

    Err(SourceError::Config(
        "not running inside recognized CI environment (GitHub Actions / GitLab CI)".to_string(),
    ))
}

fn is_all_zeros_sha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn detects_github_pr_range() {
        let mut env = HashMap::new();
        env.insert("GITHUB_ACTIONS", "true");
        env.insert("GITHUB_EVENT_PATH", "/tmp/evt.json");
        let json = r#"{"pull_request":{"base":{"sha":"aaa111"},"head":{"sha":"bbb222"}}}"#;

        let (b, h) = detect_ci_range_with(
            |k| env.get(k).map(|s| s.to_string()),
            |_| Ok(json.to_string()),
        )
        .unwrap();
        assert_eq!(b, "aaa111");
        assert_eq!(h, "bbb222");
    }

    #[test]
    fn detects_gitlab_mr_range() {
        let mut env = HashMap::new();
        env.insert("GITLAB_CI", "true");
        env.insert("CI_MERGE_REQUEST_DIFF_BASE_SHA", "base999");
        env.insert("CI_COMMIT_SHA", "head888");

        let (b, h) =
            detect_ci_range_with(|k| env.get(k).map(|s| s.to_string()), |_| unreachable!())
                .unwrap();
        assert_eq!(b, "base999");
        assert_eq!(h, "head888");
    }

    #[test]
    fn p1_11_all_zero_before_sha_on_new_branch_is_handled_for_github_and_gitlab() {
        let mut gh_env = HashMap::new();
        gh_env.insert("GITHUB_ACTIONS", "true");
        gh_env.insert("GITHUB_EVENT_PATH", "/tmp/evt.json");
        let gh_json = r#"{"before":"0000000000000000000000000000000000000000","after":"abc123"}"#;
        let (b, h) = detect_ci_range_with(
            |k| gh_env.get(k).map(|s| s.to_string()),
            |_| Ok(gh_json.to_string()),
        )
        .unwrap();
        assert_eq!(b, "");
        assert_eq!(h, "abc123");

        let mut gl_env = HashMap::new();
        gl_env.insert("GITLAB_CI", "true");
        gl_env.insert(
            "CI_COMMIT_BEFORE_SHA",
            "0000000000000000000000000000000000000000",
        );
        gl_env.insert("CI_COMMIT_SHA", "def456");
        let (gb, gh) =
            detect_ci_range_with(|k| gl_env.get(k).map(|s| s.to_string()), |_| unreachable!())
                .unwrap();
        assert_eq!(gb, "");
        assert_eq!(gh, "def456");
    }
}
