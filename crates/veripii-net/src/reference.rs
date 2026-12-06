//! Image references: `[registry/]repository[:tag][@sha256:…]`, read the
//! way `docker pull` reads them.

use std::fmt;

/// Docker Hub, as people write it and as its API is reached.
const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_API: &str = "registry-1.docker.io";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// `ghcr.io`, `registry.gitlab.com:5050`, `docker.io`.
    pub registry: String,
    /// `org/app`, `library/alpine` for Docker Hub's own images.
    pub repository: String,
    pub tag: Option<String>,
    /// `sha256:<64 hex>`.
    pub digest: Option<String>,
}

impl Reference {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("'{text}' is not an image reference: {why}");
        if text.is_empty() || text.len() > 512 {
            return Err(bad("empty or too long"));
        }
        let (rest, digest) = match text.rsplit_once('@') {
            Some((rest, digest)) => {
                let hex = digest
                    .strip_prefix("sha256:")
                    .ok_or_else(|| bad("only sha256 digests are supported"))?;
                if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(bad(
                        "the digest must be sha256: and 64 lowercase hex digits",
                    ));
                }
                (rest, Some(digest.to_string()))
            }
            None => (text, None),
        };
        let (name, tag) = match rest.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, Some(tag.to_string())),
            _ => (rest, None),
        };
        if let Some(tag) = &tag {
            let ok = !tag.is_empty()
                && tag.len() <= 128
                && !tag.starts_with(['.', '-'])
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
            if !ok {
                return Err(bad("invalid tag"));
            }
        }
        let (registry, repository) = match name.split_once('/') {
            Some((first, rest)) if first.contains(['.', ':', '[']) || first == "localhost" => {
                (first.to_string(), rest.to_string())
            }
            _ => (DOCKER_HUB.to_string(), name.to_string()),
        };
        if !valid_host(&registry) {
            return Err(bad("invalid registry name"));
        }
        let registry = registry.to_ascii_lowercase();
        let registry = match registry.as_str() {
            "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB.to_string(),
            _ => registry,
        };
        let repository = if registry == DOCKER_HUB && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        if repository.len() > 255 || !repository.split('/').all(valid_component) {
            return Err(bad(
                "the repository must be lowercase letters, digits and . _ - separated by /",
            ));
        }
        Ok(Self {
            registry,
            repository,
            tag: if digest.is_some() {
                tag
            } else {
                tag.or_else(|| Some("latest".to_string()))
            },
            digest,
        })
    }

    /// The host and port the registry API is reached at.
    pub fn api_host(&self) -> &str {
        if self.registry == DOCKER_HUB {
            DOCKER_HUB_API
        } else {
            &self.registry
        }
    }

    /// Plain HTTP is used only for a registry on this machine, as Docker
    /// does for `localhost`; everything else is HTTPS.
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.registry)
    }

    pub fn is_docker_hub(&self) -> bool {
        self.registry == DOCKER_HUB
    }

    /// What the manifest is asked for by: the digest when given, else the tag.
    pub fn manifest_ref(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or("latest")
    }

    /// `registry/repository`, without tag or digest.
    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

/// `host`, `host:port` or `[v6]:port`: nothing that could change a URL.
fn valid_host(host: &str) -> bool {
    let port_ok = |port: &str| {
        !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
    };
    if let Some(v6) = host.strip_prefix('[') {
        let Some((addr, rest)) = v6.split_once(']') else {
            return false;
        };
        let addr_ok = !addr.is_empty() && addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
        return addr_ok && (rest.is_empty() || rest.strip_prefix(':').is_some_and(port_ok));
    }
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let name_ok = !name.is_empty()
        && name.len() <= 253
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    name_ok && port.is_none_or(port_ok)
}

fn valid_component(part: &str) -> bool {
    let bytes = part.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The host of `host[:port]` is this machine.
pub(crate) fn is_loopback_host(authority: &str) -> bool {
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let host = host.to_ascii_lowercase();
    host == "localhost"
        || host == "::1"
        || host.strip_prefix("127.").is_some_and(|rest| {
            rest.split('.').count() == 3 && rest.split('.').all(|p| p.parse::<u8>().is_ok())
        })
}

#[cfg(test)]
mod tests {
    use super::Reference;

    fn parse(text: &str) -> Reference {
        Reference::parse(text).unwrap()
    }

    #[test]
    fn docker_hub_short_names() {
        let r = parse("alpine");
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.tag.as_deref(), Some("latest"));
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(parse("bitnami/redis:7").repository, "bitnami/redis");
        assert_eq!(
            parse("index.docker.io/library/alpine:3").registry,
            "docker.io"
        );
    }

    #[test]
    fn other_registries() {
        let r = parse("ghcr.io/org/app:1.2");
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag.as_deref()),
            ("ghcr.io", "org/app", Some("1.2"))
        );
        let r = parse("registry.example.com:5050/group/sub/app");
        assert_eq!(r.registry, "registry.example.com:5050");
        assert_eq!(r.repository, "group/sub/app");
        assert_eq!(r.tag.as_deref(), Some("latest"));
        let r = parse("localhost:5000/app");
        assert!(r.is_loopback());
        assert!(parse("127.0.0.1:5000/app").is_loopback());
        assert!(parse("[::1]:5000/app").is_loopback());
        assert!(!parse("ghcr.io/org/app").is_loopback());
        assert!(!parse("127.0.0.1.example.com/app").is_loopback());
    }

    #[test]
    fn digests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let r = parse(&format!("ghcr.io/org/app@{digest}"));
        assert_eq!(r.tag, None);
        assert_eq!(r.manifest_ref(), digest);
        let r = parse(&format!("ghcr.io/org/app:1@{digest}"));
        assert_eq!(r.tag.as_deref(), Some("1"));
        assert_eq!(r.manifest_ref(), digest);
        assert_eq!(r.to_string(), format!("ghcr.io/org/app:1@{digest}"));
    }

    #[test]
    fn bad_references_are_refused() {
        for text in [
            "",
            "Org/App",
            "ghcr.io/org/app:",
            "ghcr.io/org/app:-x",
            "ghcr.io/org/app@sha512:abcd",
            "ghcr.io/org/app@sha256:ABC",
            "ghcr.io/org//app",
            "ghcr.io/org/../app",
            "gh?cr.io/org/app",
            "ghcr.io:port/org/app",
            "user@ghcr.io/org/app",
            "ghcr.io/org/app#x",
        ] {
            assert!(
                Reference::parse(text).is_err(),
                "{text:?} should be refused"
            );
        }
    }
}
