//! An OCI registry in the test process, on 127.0.0.1, with synthetic
//! images. A second server plays the CDN that blobs are redirected to, so
//! tests can check what reaches another host.
//!
//! Shared with `veripii-cli/tests/cli_e2e.rs` through `#[path]`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const TOKEN: &str = "mock-registry-token";

pub fn digest_of(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// An uncompressed tar with these regular files.
pub fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        builder.append_data(&mut header, path, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// What the registry asks of clients.
#[derive(Clone, Copy, PartialEq)]
pub enum Login {
    /// No login at all.
    Open,
    /// Bearer tokens, given to anyone (as Docker Hub does for public images).
    AnonymousToken,
    /// Bearer tokens, given for this user and password only.
    Token(&'static str, &'static str),
    /// Basic authentication on every request.
    Basic(&'static str, &'static str),
}

/// One request as the server saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub server: &'static str,
    pub path: String,
    pub authorization: Option<String>,
}

#[derive(Default)]
struct State {
    manifests: HashMap<String, (String, Vec<u8>)>,
    blobs: HashMap<String, Vec<u8>>,
    /// Blobs sent with other bytes than their digest says.
    tampered: HashMap<String, Vec<u8>>,
    seen: Vec<Seen>,
}

pub struct Registry {
    /// `127.0.0.1:<port>`.
    pub host: String,
    pub cdn: String,
    state: Arc<Mutex<State>>,
}

/// A built image: what tests refer to.
pub struct Image {
    pub manifest_digest: String,
    pub config: Vec<u8>,
    /// Compressed layers, as served.
    pub layers: Vec<Vec<u8>>,
    /// Uncompressed layer digests, as in the settings.
    pub diff_ids: Vec<String>,
}

impl Registry {
    pub fn start(login: Login, redirect_blobs: bool) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cdn = cdn_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        {
            let state = state.clone();
            let cdn = cdn.clone();
            let host = host.clone();
            serve(listener, move |request| {
                registry_answer(&state, &host, &cdn, login, redirect_blobs, request)
            });
        }
        {
            let state = state.clone();
            serve(cdn_listener, move |request| cdn_answer(&state, request));
        }
        Self { host, cdn, state }
    }

    pub fn put_manifest(&self, reference: &str, media_type: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .manifests
            .insert(reference.to_string(), (media_type.to_string(), bytes));
    }

    pub fn put_blob(&self, data: &[u8]) -> String {
        let digest = digest_of(data);
        self.state
            .lock()
            .unwrap()
            .blobs
            .insert(digest.clone(), data.to_vec());
        digest
    }

    /// Serves `data` instead of the blob with this digest.
    pub fn tamper(&self, digest: &str, data: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .tampered
            .insert(digest.to_string(), data);
    }

    /// The bytes of a stored manifest.
    pub fn manifest(&self, reference: &str) -> Vec<u8> {
        self.state.lock().unwrap().manifests[reference].1.clone()
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    /// An image of gzip layers made of these tars, stored under `tag`
    /// (and its digest). Returns the manifest's digest and the parts.
    pub fn put_image(&self, tag: &str, arch: &str, tars: &[Vec<u8>]) -> Image {
        let image = self.store_image(arch, tars);
        let manifest = self.state.lock().unwrap().manifests[&image.manifest_digest].clone();
        self.put_manifest(tag, &manifest.0, manifest.1);
        image
    }

    /// Stores an image under its digest only.
    pub fn store_image(&self, arch: &str, tars: &[Vec<u8>]) -> Image {
        let diff_ids: Vec<String> = tars.iter().map(|t| digest_of(t)).collect();
        let layers: Vec<Vec<u8>> = tars.iter().map(|t| gzip(t)).collect();
        let config = serde_json::to_vec(&json!({
            "architecture": arch,
            "os": "linux",
            "config": {"Env": ["PATH=/usr/bin", "MODE=test"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
            "history": [{"created_by": "RUN make"}],
        }))
        .unwrap();
        let config_digest = self.put_blob(&config);
        let layer_descriptors: Vec<Value> = layers
            .iter()
            .map(|l| {
                json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": self.put_blob(l),
                    "size": l.len(),
                })
            })
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len(),
            },
            "layers": layer_descriptors,
        }))
        .unwrap();
        let manifest_digest = digest_of(&manifest);
        self.put_manifest(&manifest_digest, OCI_MANIFEST, manifest);
        Image {
            manifest_digest,
            config,
            layers,
            diff_ids,
        }
    }

    /// An index under `tag` naming these images by platform, with an
    /// attestation manifest that must not be picked.
    pub fn put_index(&self, tag: &str, images: &[(&str, &Image)]) -> String {
        let manifests = self.state.lock().unwrap().manifests.clone();
        let mut entries: Vec<Value> = images
            .iter()
            .map(|(arch, image)| {
                json!({
                    "mediaType": OCI_MANIFEST,
                    "digest": image.manifest_digest,
                    "size": manifests[&image.manifest_digest].1.len(),
                    "platform": {"os": "linux", "architecture": arch},
                })
            })
            .collect();
        entries.insert(
            0,
            json!({
                "mediaType": OCI_MANIFEST,
                "digest": format!("sha256:{}", "0".repeat(64)),
                "size": 10,
                "platform": {"os": "unknown", "architecture": "unknown"},
                "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
            }),
        );
        let index = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": entries,
        }))
        .unwrap();
        let digest = digest_of(&index);
        self.put_manifest(&digest, OCI_INDEX, index.clone());
        self.put_manifest(tag, OCI_INDEX, index);
        digest
    }
}

struct Request {
    path: String,
    authorization: Option<String>,
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn answer(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Answer {
    Answer {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body,
    }
}

fn serve(listener: TcpListener, handler: impl Fn(&Request) -> Answer + Send + Sync + 'static) {
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let handler = handler.clone();
            std::thread::spawn(move || handle(stream, &*handler));
        }
    });
}

fn handle(stream: TcpStream, handler: &dyn Fn(&Request) -> Answer) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let path = line.split(' ').nth(1).unwrap_or("/").to_string();
    let mut authorization = None;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 {
            break;
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorization = Some(value.trim().to_string());
        }
    }
    let reply = handler(&Request {
        path,
        authorization,
    });
    let mut out = stream;
    let mut head = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.body.len()
    );
    for (name, value) in &reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = out.write_all(head.as_bytes());
    let _ = out.write_all(&reply.body);
    let _ = out.flush();
}

fn registry_answer(
    state: &Mutex<State>,
    host: &str,
    cdn: &str,
    login: Login,
    redirect_blobs: bool,
    request: &Request,
) -> Answer {
    state.lock().unwrap().seen.push(Seen {
        server: "registry",
        path: request.path.clone(),
        authorization: request.authorization.clone(),
    });
    if request.path.starts_with("/token") {
        let allowed = match login {
            Login::AnonymousToken => true,
            Login::Token(user, password) => {
                request.authorization.as_deref()
                    == Some(&format!(
                        "Basic {}",
                        STANDARD.encode(format!("{user}:{password}"))
                    ))
            }
            _ => false,
        };
        return if allowed {
            answer(
                200,
                &[("Content-Type", "application/json")],
                json!({ "token": TOKEN }).to_string().into_bytes(),
            )
        } else {
            answer(401, &[], b"{}".to_vec())
        };
    }
    let Some(rest) = request.path.strip_prefix("/v2/") else {
        return answer(404, &[], Vec::new());
    };
    let authorized = match login {
        Login::Open => true,
        Login::AnonymousToken | Login::Token(..) => {
            request.authorization.as_deref() == Some(&format!("Bearer {TOKEN}"))
        }
        Login::Basic(user, password) => {
            request.authorization.as_deref()
                == Some(&format!(
                    "Basic {}",
                    STANDARD.encode(format!("{user}:{password}"))
                ))
        }
    };
    if !authorized {
        let repository = rest.split("/manifests/").next().unwrap_or_default();
        let repository = repository.split("/blobs/").next().unwrap_or_default();
        let challenge = match login {
            Login::Basic(..) => r#"Basic realm="mock""#.to_string(),
            _ => format!(
                r#"Bearer realm="http://{host}/token",service="mock",scope="repository:{repository}:pull""#
            ),
        };
        return answer(401, &[("WWW-Authenticate", &challenge)], b"{}".to_vec());
    }
    let state = state.lock().unwrap();
    if let Some((_, reference)) = rest.split_once("/manifests/") {
        return match state.manifests.get(reference) {
            Some((media_type, bytes)) => answer(
                200,
                &[
                    ("Content-Type", media_type),
                    ("Docker-Content-Digest", &digest_of(bytes)),
                ],
                bytes.clone(),
            ),
            None => answer(404, &[], Vec::new()),
        };
    }
    if let Some((_, digest)) = rest.split_once("/blobs/") {
        if !state.blobs.contains_key(digest) {
            return answer(404, &[], Vec::new());
        }
        if redirect_blobs {
            let location = format!("http://{cdn}/cdn/{digest}?signature=abc");
            return answer(307, &[("Location", &location)], Vec::new());
        }
        let body = state
            .tampered
            .get(digest)
            .unwrap_or(&state.blobs[digest])
            .clone();
        return answer(200, &[("Content-Type", "application/octet-stream")], body);
    }
    answer(404, &[], Vec::new())
}

fn cdn_answer(state: &Mutex<State>, request: &Request) -> Answer {
    let mut state = state.lock().unwrap();
    state.seen.push(Seen {
        server: "cdn",
        path: request.path.clone(),
        authorization: request.authorization.clone(),
    });
    let digest = request
        .path
        .strip_prefix("/cdn/")
        .and_then(|p| p.split('?').next())
        .unwrap_or_default();
    match state.tampered.get(digest).or(state.blobs.get(digest)) {
        Some(body) => answer(200, &[], body.clone()),
        None => answer(404, &[], Vec::new()),
    }
}
