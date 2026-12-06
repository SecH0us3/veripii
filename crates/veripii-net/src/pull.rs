//! Downloads one image into a temporary OCI image layout folder, which
//! `ImageSource` then reads like an image saved with `skopeo copy`.
//!
//! Every blob is checked against its digest and its size while it is
//! written, and the folder is readable by the current user only.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::client::{Client, Reply};

/// Manifests and indexes are small JSON files.
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// The image settings, as `ImageSource` reads them.
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
/// Layers in one image. Docker allows 127.
const MAX_LAYERS: usize = 1000;
/// Platforms read from an index.
const MAX_PLATFORMS: usize = 256;
/// Layers downloaded for one image, all together.
pub const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const MANIFEST_TYPES: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

/// A manifest or index as the registry sent it.
struct Document {
    bytes: Vec<u8>,
    value: Value,
    media_type: String,
    digest: String,
}

impl Document {
    fn is_index(&self) -> bool {
        INDEX_TYPES.contains(&self.media_type.as_str())
    }
}

/// An image downloaded to a folder.
pub struct Pulled {
    pub dir: TempDir,
    /// `registry/repository@sha256:…` of the manifest read.
    pub name: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `sha256:<64 lowercase hex>`, the only digest `ImageSource` reads.
fn check_digest(digest: &str) -> Result<&str, String> {
    match digest.strip_prefix("sha256:") {
        Some(hex)
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(hex)
        }
        _ => Err(format!("unsupported digest '{}'", printable(digest))),
    }
}

/// A value from the registry, safe to put in a message.
fn printable(text: &str) -> String {
    text.chars()
        .take(100)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// `{"digest", "size"}` of a descriptor, checked.
fn descriptor(value: &Value, limit: u64, what: &str) -> Result<(String, u64), String> {
    let digest = value["digest"]
        .as_str()
        .ok_or_else(|| format!("the {what} has no digest"))?;
    check_digest(digest)?;
    let size = value["size"]
        .as_u64()
        .ok_or_else(|| format!("the {what} has no size"))?;
    if size > limit {
        return Err(format!("the {what} is too large ({size} bytes)"));
    }
    Ok((digest.to_string(), size))
}

/// `os/architecture[/variant]`, safe to print: the registry wrote it.
fn platform_of(platform: &Value) -> String {
    let mut name = format!(
        "{}/{}",
        platform["os"].as_str().unwrap_or("unknown"),
        platform["architecture"].as_str().unwrap_or("unknown")
    );
    if let Some(variant) = platform["variant"].as_str() {
        name.push('/');
        name.push_str(variant);
    }
    printable(&name)
}

/// `linux/arm64` also picks `linux/arm64/v8`, as for `--input`.
fn matches_platform(wanted: &str, platform: &str) -> bool {
    platform == wanted || platform.starts_with(&format!("{wanted}/"))
}

fn status_error(client: &Client, reply: &Reply, what: &str) -> String {
    match reply.status().as_u16() {
        401 | 403 => client.denied("refused access"),
        404 => format!(
            "{what} not found in {} (check the name and the tag)",
            client.reference.name()
        ),
        429 => format!(
            "registry {} limits the number of downloads; try again later or log in",
            client.reference.registry
        ),
        code => format!(
            "registry {} answered HTTP {code} for {what}",
            client.reference.registry
        ),
    }
}

/// Reads a manifest or an index by tag or digest. With `expected`, its
/// digest and size must match.
fn document(
    client: &mut Client,
    reference: &str,
    expected: Option<(&str, u64)>,
) -> Result<Document, String> {
    let accept = [INDEX_TYPES, MANIFEST_TYPES].concat().join(", ");
    let reply = client.get(&format!("manifests/{reference}"), &accept)?;
    if reply.status().as_u16() != 200 {
        return Err(status_error(client, &reply, "the image"));
    }
    let header_type = reply
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or_default().trim().to_string());
    let mut bytes = Vec::new();
    reply
        .into_body()
        .into_reader()
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read the manifest: {e}"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("the manifest is too large".to_string());
    }
    let digest = format!("sha256:{}", sha256_hex(&bytes));
    if let Some((want, size)) = expected {
        if digest != want || bytes.len() as u64 != size {
            return Err(format!("the manifest {want} does not match its digest"));
        }
    } else if reference.starts_with("sha256:") && digest != reference {
        return Err(format!(
            "the manifest {reference} does not match its digest"
        ));
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "the manifest is not JSON".to_string())?;
    if value["schemaVersion"].as_u64() == Some(1) {
        return Err("schema 1 manifests (Docker before 1.10) are not supported".to_string());
    }
    let known = |t: &str| INDEX_TYPES.contains(&t) || MANIFEST_TYPES.contains(&t);
    let media_type = value["mediaType"]
        .as_str()
        .map(str::to_string)
        .filter(|t| known(t))
        .or(header_type.filter(|t| known(t)))
        .or_else(|| {
            if value["manifests"].is_array() {
                Some(INDEX_TYPES[0].to_string())
            } else if value["layers"].is_array() {
                Some(MANIFEST_TYPES[0].to_string())
            } else {
                None
            }
        })
        .ok_or("the registry sent a manifest of an unknown type")?;
    Ok(Document {
        bytes,
        value,
        media_type,
        digest,
    })
}

/// Image manifests an index names, without attestations.
fn platforms(index: &Value) -> Vec<&Value> {
    index["manifests"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|d| {
            MANIFEST_TYPES.contains(&d["mediaType"].as_str().unwrap_or_default())
                && d["platform"]["os"] != "unknown"
                && !d["annotations"]["vnd.docker.reference.type"].is_string()
        })
        .take(MAX_PLATFORMS)
        .collect()
}

/// The image manifest to read: the document itself, or the platform chosen
/// from an index (`wanted`, or the first one).
fn image_manifest(
    client: &mut Client,
    top: Document,
    wanted: Option<&str>,
) -> Result<(Document, String), String> {
    if !top.is_index() {
        return Ok((top, String::new()));
    }
    let found = platforms(&top.value);
    let names: Vec<String> = found.iter().map(|d| platform_of(&d["platform"])).collect();
    let pick = match wanted {
        Some(wanted) => names.iter().position(|p| matches_platform(wanted, p)),
        None => (!found.is_empty()).then_some(0),
    };
    let Some(pick) = pick else {
        let mut distinct = names.clone();
        distinct.sort();
        distinct.dedup();
        return Err(match wanted {
            Some(wanted) => format!(
                "the image has no platform '{wanted}'; it has: {}",
                distinct.join(", ")
            ),
            None => "the image lists no manifests".to_string(),
        });
    };
    let (digest, size) = descriptor(found[pick], MAX_MANIFEST_BYTES, "manifest")?;
    let manifest = document(client, &digest, Some((&digest, size)))?;
    if manifest.is_index() {
        return Err("nested image indexes are not supported".to_string());
    }
    Ok((manifest, names[pick].clone()))
}

/// Downloads a blob to `path`, checking its size and digest on the way.
fn blob(client: &mut Client, digest: &str, size: u64, path: &Path) -> Result<(), String> {
    if path.exists() {
        // The same blob twice in one image: already checked.
        return Ok(());
    }
    let reply = client.get(&format!("blobs/{digest}"), "*/*")?;
    if reply.status().as_u16() != 200 {
        return Err(status_error(client, &reply, &format!("blob {digest}")));
    }
    let partial = path.with_extension("partial");
    let mut out = BufWriter::new(
        File::create(&partial).map_err(|e| format!("cannot write {}: {e}", partial.display()))?,
    );
    let mut reader = reply.into_body().into_reader().take(size + 1);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|e| format!("download of {digest} failed: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > size {
            return Err(format!("blob {digest} is larger than its manifest says"));
        }
        hasher.update(&buffer[..n]);
        out.write_all(&buffer[..n])
            .map_err(|e| format!("cannot write {}: {e}", partial.display()))?;
    }
    if total != size {
        return Err(format!("blob {digest} is shorter than its manifest says"));
    }
    if hex::encode(hasher.finalize()) != check_digest(digest)? {
        return Err(format!("blob {digest} does not match its digest"));
    }
    out.flush()
        .map_err(|e| format!("cannot write {}: {e}", partial.display()))?;
    drop(out);
    std::fs::rename(&partial, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn blob_path(dir: &Path, digest: &str) -> Result<std::path::PathBuf, String> {
    Ok(dir.join("blobs").join("sha256").join(check_digest(digest)?))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The settings of an image manifest, downloaded and parsed.
fn config(client: &mut Client, manifest: &Value) -> Result<(String, Vec<u8>, Value), String> {
    let (digest, size) = descriptor(&manifest["config"], MAX_CONFIG_BYTES, "image settings")?;
    let reply = client.get(&format!("blobs/{digest}"), "*/*")?;
    if reply.status().as_u16() != 200 {
        return Err(status_error(client, &reply, "the image settings"));
    }
    let mut bytes = Vec::new();
    reply
        .into_body()
        .into_reader()
        .take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read the image settings: {e}"))?;
    if bytes.len() as u64 != size || format!("sha256:{}", sha256_hex(&bytes)) != digest {
        return Err(format!(
            "the image settings {digest} do not match their digest"
        ));
    }
    let value = serde_json::from_slice(&bytes)
        .map_err(|_| "the image settings are not JSON".to_string())?;
    Ok((digest, bytes, value))
}

fn diff_ids(config: &Value) -> Vec<String> {
    config["rootfs"]["diff_ids"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect()
}

/// The manifest and settings of the image to download.
pub struct Resolved {
    manifest: Document,
    config_digest: String,
    config_bytes: Vec<u8>,
    config: Value,
    /// `os/architecture[/variant]`.
    pub platform: String,
}

/// Reads the manifest of the image `client` names, for one platform
/// (`wanted`, or the first one), and its settings.
pub fn resolve(client: &mut Client, wanted: Option<&str>) -> Result<Resolved, String> {
    let manifest_ref = client.reference.manifest_ref().to_string();
    let top = document(client, &manifest_ref, None)?;
    let (manifest, mut platform) = image_manifest(client, top, wanted)?;
    let (config_digest, config_bytes, config) = config(client, &manifest.value)?;
    if platform.is_empty() {
        platform = platform_of(&config);
    }
    if let Some(wanted) = wanted
        && !matches_platform(wanted, &platform)
    {
        return Err(format!(
            "the image has no platform '{wanted}'; it has: {platform}"
        ));
    }
    Ok(Resolved {
        manifest,
        config_digest,
        config_bytes,
        config,
        platform,
    })
}

/// Downloads a resolved image into a temporary OCI image layout. Layers
/// whose `diff_id` is in `skip` (the base image) are not downloaded.
pub fn download(
    client: &mut Client,
    resolved: Resolved,
    skip: &HashSet<String>,
) -> Result<Pulled, String> {
    let Resolved {
        manifest,
        config_digest,
        config_bytes,
        config,
        ..
    } = resolved;
    let layers = manifest.value["layers"]
        .as_array()
        .ok_or("the manifest lists no layers")?;
    if layers.len() > MAX_LAYERS {
        return Err(format!("the image has more than {MAX_LAYERS} layers"));
    }
    let ids = diff_ids(&config);
    let mut wanted_layers = Vec::new();
    let mut total = 0u64;
    for (i, layer) in layers.iter().enumerate() {
        let (digest, size) = descriptor(layer, MAX_IMAGE_BYTES, "layer")?;
        // The base image's layers are left out by `ImageSource` unread.
        if ids.len() == layers.len() && skip.contains(&ids[i]) {
            continue;
        }
        // Layers Windows images keep outside the registry: reported as
        // skipped by `ImageSource`.
        if layer["mediaType"]
            .as_str()
            .is_some_and(|t| t.contains("foreign") || t.contains("nondistributable"))
        {
            continue;
        }
        total = total.saturating_add(size);
        wanted_layers.push((digest, size));
    }
    if total > MAX_IMAGE_BYTES {
        return Err(format!(
            "the image is too large to download ({total} bytes of layers; the limit is {MAX_IMAGE_BYTES})"
        ));
    }

    // Created with mode 0700 on Unix: the layers may hold personal data.
    let dir = tempfile::Builder::new()
        .prefix("veripii-image-")
        .tempdir()
        .map_err(|e| format!("cannot create a temporary folder: {e}"))?;
    let blobs = dir.path().join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs)
        .map_err(|e| format!("cannot create {}: {e}", blobs.display()))?;
    write(&blob_path(dir.path(), &manifest.digest)?, &manifest.bytes)?;
    write(&blob_path(dir.path(), &config_digest)?, &config_bytes)?;
    for (digest, size) in &wanted_layers {
        blob(client, digest, *size, &blob_path(dir.path(), digest)?)?;
    }
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX_TYPES[0],
        "manifests": [{
            "mediaType": manifest.media_type,
            "digest": manifest.digest,
            "size": manifest.bytes.len(),
        }],
    });
    write(
        &dir.path().join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    write(&dir.path().join("index.json"), index.to_string().as_bytes())?;
    Ok(Pulled {
        name: format!("{}@{}", client.reference.name(), manifest.digest),
        dir,
    })
}

/// The layers (`diff_id`s) of an image in a registry, read from its
/// manifests and settings only: no layer is downloaded. With `platform`,
/// only that platform of a multi-platform image is read (each manifest
/// read counts as a download on Docker Hub); without it, every platform.
pub fn layers_of(client: &mut Client, platform: Option<&str>) -> Result<HashSet<String>, String> {
    let manifest_ref = client.reference.manifest_ref().to_string();
    let top = document(client, &manifest_ref, None)?;
    let mut manifests = Vec::new();
    if top.is_index() {
        let found: Vec<(String, u64)> = platforms(&top.value)
            .into_iter()
            .filter(|d| {
                let name = platform_of(&d["platform"]);
                platform.is_none_or(|p| matches_platform(p, &name) || matches_platform(&name, p))
            })
            .map(|d| descriptor(d, MAX_MANIFEST_BYTES, "manifest"))
            .collect::<Result<_, _>>()?;
        for (digest, size) in found {
            let manifest = document(client, &digest, Some((&digest, size)))?;
            if !manifest.is_index() {
                manifests.push(manifest);
            }
        }
    } else {
        manifests.push(top);
    }
    let mut layers = HashSet::new();
    for manifest in manifests {
        let (_, _, config) = config(client, &manifest.value)?;
        layers.extend(diff_ids(&config));
    }
    Ok(layers)
}
