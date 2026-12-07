//! HTTP to one repository of a registry: the token flow and redirects.
//!
//! Redirects are followed here, not by the HTTP library, so that the
//! `Authorization` header goes only to the registry itself: blobs are often
//! served from another host (a CDN or object storage), which must not see
//! the token. A redirect from HTTPS to plain HTTP is refused.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ureq::Agent;
use ureq::http::Response;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

use crate::auth::{self, Credentials, EnvFn, parse_challenge};
use crate::reference::{Reference, is_loopback_host};

const MAX_REDIRECTS: usize = 5;
/// A token answer is a small JSON object.
const MAX_TOKEN_BYTES: u64 = 1024 * 1024;

/// An absolute `http` or `https` URL, split into what the checks need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub scheme: &'static str,
    /// `host[:port]`, lowercase, without a default port.
    pub authority: String,
    /// Starts with `/`; may hold a query.
    pub path: String,
}

impl Url {
    pub fn parse(text: &str) -> Option<Self> {
        let (scheme, rest) = if let Some(rest) = text.strip_prefix("https://") {
            ("https", rest)
        } else {
            ("http", text.strip_prefix("http://")?)
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        // No user information in a URL: it would carry a password.
        if authority.is_empty()
            || authority.contains('@')
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return None;
        }
        let mut path = rest[end..]
            .split('#')
            .next()
            .unwrap_or_default()
            .to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return None;
        }
        let authority = authority.to_ascii_lowercase();
        let default_port = if scheme == "https" { ":443" } else { ":80" };
        let authority = authority
            .strip_suffix(default_port)
            .map(str::to_string)
            .unwrap_or(authority);
        Some(Self {
            scheme,
            authority,
            path,
        })
    }

    /// The URL a `Location` header points to, seen from this one.
    pub fn join(&self, location: &str) -> Option<Self> {
        if location.starts_with("https://") || location.starts_with("http://") {
            return Self::parse(location);
        }
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme));
        }
        let path = if location.starts_with('/') {
            location.to_string()
        } else {
            let dir = self.path.split('?').next().unwrap_or("/");
            let dir = &dir[..dir.rfind('/').map_or(0, |i| i + 1)];
            format!("{dir}{location}")
        };
        Self::parse(&format!("{}://{}{path}", self.scheme, self.authority))
    }

    pub fn same_origin(&self, other: &Url) -> bool {
        self.scheme == other.scheme && self.authority == other.authority
    }

    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.authority)
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.authority, self.path)
    }
}

/// Percent-encodes a query value.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// rustls with *ring*: it builds for every release target with a plain C
/// compiler. rustls marks it deprecated for lacking post-quantum key
/// exchange, which `aws-lc-rs` has but at the cost of a heavier build.
#[allow(deprecated)]
fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn agent(loopback: bool) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(crypto())
        .build();
    let mut config = Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(!loopback)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(120)))
        .timeout_per_read(Some(Duration::from_secs(120)))
        .user_agent(concat!("veripii/", env!("CARGO_PKG_VERSION")))
        .tls_config(tls);
    if loopback {
        // A proxy from the environment is for the outside world.
        config = config.proxy(None);
    }
    config.build().new_agent()
}

/// One repository of one registry, with the authorization it earned.
pub(crate) struct Client {
    agent: Agent,
    pub reference: Reference,
    base: Url,
    credentials: Option<Credentials>,
    /// `Bearer <token>` or `Basic <…>`, once the registry asked for it.
    authorization: Option<Zeroizing<String>>,
}

pub(crate) type Reply = Response<ureq::Body>;

impl Client {
    pub fn new(reference: Reference, env: &EnvFn) -> Result<Self, String> {
        let loopback = reference.is_loopback();
        let scheme = if loopback { "http" } else { "https" };
        let base = Url::parse(&format!("{scheme}://{}/", reference.api_host()))
            .ok_or_else(|| format!("invalid registry '{}'", reference.registry))?;
        let credentials = auth::lookup(&reference, env);
        Ok(Self {
            agent: agent(loopback),
            reference,
            base,
            credentials,
            authorization: None,
        })
    }

    /// `GET /v2/<repository>/<tail>`, authorizing when the registry asks,
    /// and again when a token runs out during a long download.
    pub fn get(&mut self, tail: &str, accept: &str) -> Result<Reply, String> {
        let url = Url {
            path: format!("/v2/{}/{tail}", self.reference.repository),
            ..self.base.clone()
        };
        let (reply, same_origin) = self.follow(&url, accept, self.authorization.clone())?;
        if reply.status().as_u16() != 401 {
            return Ok(reply);
        }
        if !same_origin {
            return Err(format!(
                "redirected host refused the download with HTTP 401 for '{}'",
                self.reference.name()
            ));
        }
        let challenge = reply
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_challenge);
        drop(reply);
        let Some(challenge) = challenge else {
            return Err(self.denied("asked for credentials in a way veripii does not read"));
        };
        let authorization = match challenge.scheme.as_str() {
            "bearer" => self.token(&challenge)?,
            "basic" => match &self.credentials {
                Some(credentials) => credentials.basic(),
                None => return Err(self.denied("asks for a user name and password")),
            },
            _ => return Err(self.denied("asks for an unsupported kind of login")),
        };
        self.authorization = Some(authorization);
        self.follow(&url, accept, self.authorization.clone())
            .map(|(reply, _)| reply)
    }

    /// An error for a refused login, naming where credentials come from.
    pub fn denied(&self, what: &str) -> String {
        let hint = "credentials are read from ~/.docker/config.json (docker login), \
                    GITHUB_TOKEN for ghcr.io, or CI_REGISTRY_USER and CI_REGISTRY_PASSWORD \
                    (or CI_JOB_TOKEN) for the GitLab registry in CI_REGISTRY";
        let used = match &self.credentials {
            Some(c) => format!("used credentials from {}", c.origin),
            None => "no credentials found".to_string(),
        };
        format!(
            "registry {} {what} for '{}' ({used}); {hint}",
            self.reference.registry,
            self.reference.name()
        )
    }

    /// Asks the token service named by the registry for a pull token.
    fn token(&self, challenge: &auth::Challenge) -> Result<Zeroizing<String>, String> {
        let realm = challenge
            .param("realm")
            .and_then(Url::parse)
            .ok_or_else(|| self.denied("names no valid token service"))?;
        // The credentials go to the token service over HTTPS only, unless
        // both are on this machine.
        if realm.scheme != "https" && !(realm.is_loopback() && self.base.is_loopback()) {
            return Err(self.denied("names a token service without HTTPS"));
        }
        let mut query = Vec::new();
        if let Some(service) = challenge.param("service") {
            query.push(format!("service={}", encode(service)));
        }
        query.push(format!(
            "scope={}",
            encode(&format!("repository:{}:pull", self.reference.repository))
        ));
        let separator = if realm.path.contains('?') { '&' } else { '?' };
        let url = Url {
            path: format!("{}{separator}{}", realm.path, query.join("&")),
            ..realm.clone()
        };
        let basic = self.credentials.as_ref().map(Credentials::basic);
        let (reply, _) = self.follow_from(&url, "application/json", basic, &realm)?;
        let status = reply.status().as_u16();
        if status == 401 || status == 403 {
            return Err(self.denied("refused the login"));
        }
        if status != 200 {
            return Err(format!(
                "the token service of {} answered HTTP {status}",
                self.reference.registry
            ));
        }
        let mut body = Zeroizing::new(Vec::new());
        reply
            .into_body()
            .into_reader()
            .take(MAX_TOKEN_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("cannot read the token answer: {e}"))?;
        if body.len() as u64 > MAX_TOKEN_BYTES {
            return Err("the token answer is too large".to_string());
        }
        let value: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| "the token answer is not JSON".to_string())?;
        let token = value["token"]
            .as_str()
            .or_else(|| value["access_token"].as_str())
            .filter(|t| !t.is_empty())
            .ok_or("the token answer holds no token")?;
        // A header value cannot hold line breaks or other control bytes.
        if token.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("the token answer holds an invalid token".to_string());
        }
        Ok(Zeroizing::new(format!("Bearer {token}")))
    }

    fn follow(
        &self,
        url: &Url,
        accept: &str,
        authorization: Option<Zeroizing<String>>,
    ) -> Result<(Reply, bool), String> {
        self.follow_from(url, accept, authorization, &self.base)
    }

    /// GET with redirects. `authorization` is sent only while the URL stays
    /// on `origin`; once a redirect leaves it, it is dropped for good.
    /// Returns the final reply and whether its URL remained on `origin`.
    fn follow_from(
        &self,
        url: &Url,
        accept: &str,
        authorization: Option<Zeroizing<String>>,
        origin: &Url,
    ) -> Result<(Reply, bool), String> {
        let mut url = url.clone();
        let mut authorization = authorization;
        for _ in 0..=MAX_REDIRECTS {
            let same_origin = url.same_origin(origin);
            if !same_origin {
                authorization = None;
            }
            let mut request = self.agent.get(url.to_string()).header("Accept", accept);
            if let Some(value) = &authorization {
                request = request.header("Authorization", value.as_str());
            }
            let reply = request.call().map_err(|e| match e {
                // Its text would repeat the URL, which may be signed.
                ureq::Error::BadUri(_) => format!("{} sent an invalid URL", origin.authority),
                e => format!("cannot reach {}: {e}", url.authority),
            })?;
            let status = reply.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok((reply, same_origin));
            }
            let next = reply
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .and_then(|location| url.join(location))
                .ok_or_else(|| format!("{} sent an invalid redirect", url.authority))?;
            if url.scheme == "https" && next.scheme != "https" {
                return Err(format!(
                    "{} redirected from HTTPS to plain HTTP; refused",
                    url.authority
                ));
            }
            url = next;
        }
        Err(format!("too many redirects from {}", origin.authority))
    }
}

#[cfg(test)]
mod tests {
    use super::{Url, encode};

    #[test]
    fn urls_are_parsed_and_joined() {
        let u = Url::parse("https://GHCR.io:443/v2/org/app/blobs/x?a=1#frag").unwrap();
        assert_eq!(u.authority, "ghcr.io");
        assert_eq!(u.path, "/v2/org/app/blobs/x?a=1");
        assert_eq!(
            u.join("/other").unwrap().to_string(),
            "https://ghcr.io/other"
        );
        assert_eq!(
            u.join("y?b=2").unwrap().to_string(),
            "https://ghcr.io/v2/org/app/blobs/y?b=2"
        );
        assert_eq!(
            u.join("//cdn.example.com/z").unwrap().to_string(),
            "https://cdn.example.com/z"
        );
        assert!(!u.same_origin(&u.join("https://ghcr.io:8443/").unwrap()));
        assert!(u.same_origin(&u.join("https://ghcr.io/x").unwrap()));
        // User information would carry a password.
        assert!(Url::parse(&format!("https://user:{}@ghcr.io/", "pw")).is_none());
        assert!(Url::parse("ftp://ghcr.io/").is_none());
        assert!(Url::parse("https://ghcr.io/a b").is_none());
        assert!(Url::parse("https://ghcr.io/a\r\nX: y").is_none());
        assert_eq!(Url::parse("https://ghcr.io").unwrap().path, "/");
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(
            encode("repository:org/app:pull"),
            "repository%3Aorg%2Fapp%3Apull"
        );
    }

    #[test]
    fn cross_origin_redirect_401_does_not_call_realm_or_leak_credentials() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let realm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let realm_addr = realm_listener.local_addr().unwrap();
        realm_listener.set_nonblocking(true).unwrap();
        let realm_hit = Arc::new(AtomicBool::new(false));
        let realm_hit_bg = Arc::clone(&realm_hit);

        let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cdn_addr = cdn_listener.local_addr().unwrap();

        let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();

        let reg_thread = std::thread::spawn(move || {
            let (mut s, _) = reg_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{cdn_addr}/blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        });

        let cdn_thread = std::thread::spawn(move || {
            let (mut s, _) = cdn_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{realm_addr}/steal\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        });

        let reference =
            crate::reference::Reference::parse(&format!("{reg_addr}/org/app:1")).unwrap();
        let mut client = super::Client {
            agent: super::agent(true),
            base: Url {
                scheme: "http",
                authority: reg_addr.to_string(),
                path: "/".to_string(),
            },
            reference,
            credentials: Some(crate::auth::Credentials {
                user: "u".to_string(),
                secret: zeroize::Zeroizing::new("top-secret".to_string()),
                origin: "test",
            }),
            authorization: None,
        };
        let err = client.get("blobs/sha256:abc", "*/*").unwrap_err();
        assert!(err.contains("redirected host refused"), "{err}");

        if realm_listener.accept().is_ok() {
            realm_hit_bg.store(true, Ordering::SeqCst);
        }
        reg_thread.join().unwrap();
        cdn_thread.join().unwrap();
        assert!(
            !realm_hit.load(Ordering::SeqCst),
            "must never contact attacker realm after cross-origin redirect"
        );
    }
}
