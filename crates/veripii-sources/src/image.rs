//! Container images read from a file: a `docker save` or `podman save`
//! archive, or an OCI image layout (as a tar or a folder).
//!
//! Every layer is read, not only the files of the final image: a file that
//! a later layer deletes is still in the image, and anyone who pulls it can
//! read it. Such files are marked `(deleted)`, and older versions of a file
//! that a later layer replaces are marked `(replaced)`.
//!
//! The archive is read three times, never held in memory: the layers'
//! digests are checked, their file lists are read to find what later layers
//! delete or replace, then the files are scanned one at a time.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{SyncSender, sync_channel};

use serde_json::Value;
use sha2::{Digest, Sha256};
use veripii_core::{BaseImageSummary, Location, ScanSummary, ScanUnit, Source, SourceError};
use zeroize::Zeroizing;

use crate::binary::{classify_plain_blob, detect_utf16, is_probably_binary};
use crate::container::{expand, is_container, join};

/// Larger files are not read, as for `scan fs` in the hook.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Files scanned in one image, all layers together.
const MAX_FILES: usize = 1_000_000;
/// Maximum non-whiteout tar entries recorded per layer during the fate-listing
/// pass. Whiteouts and opaque markers are always recorded past this cap so
/// deleted files in earlier layers are still marked `(deleted)`.
const MAX_LAYER_LIST_ENTRIES: usize = 1_000_000;
/// Manifests, indexes and settings are small JSON files.
const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;
/// Units waiting for the scanner.
const QUEUE: usize = 32;

pub struct ImageSource {
    input: PathBuf,
    name: Option<PathBuf>,
    base_images: Vec<PathBuf>,
    base_layers: HashSet<String>,
    platform: Option<String>,
    extract_containers: bool,
    /// Set by `stream` when base images are given.
    base_summary: Mutex<Option<BaseImageSummary>>,
}

impl ImageSource {
    pub fn new(input: PathBuf) -> Self {
        Self {
            input,
            name: None,
            base_images: Vec::new(),
            base_layers: HashSet::new(),
            platform: None,
            extract_containers: true,
            base_summary: Mutex::new(None),
        }
    }

    /// How addresses name the image instead of the input path, such as
    /// `ghcr.io/org/app@sha256:…` for an image downloaded to a folder.
    pub fn with_name(mut self, name: PathBuf) -> Self {
        self.name = Some(name);
        self
    }

    /// Images whose layers are left out: the image was built on them.
    pub fn with_base_images(mut self, base_images: Vec<PathBuf>) -> Self {
        self.base_images = base_images;
        self
    }

    /// Layers left out, by the digest of the unpacked layer (`diff_id`).
    /// They are neither checked nor read, so they may be missing.
    pub fn with_base_layers(mut self, base_layers: HashSet<String>) -> Self {
        self.base_layers = base_layers;
        self
    }

    /// `os/architecture[/variant]`, for an image built for several platforms.
    pub fn with_platform(mut self, platform: Option<String>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_extract_containers(mut self, extract_containers: bool) -> Self {
        self.extract_containers = extract_containers;
        self
    }
}

impl Source for ImageSource {
    fn name(&self) -> &'static str {
        "image"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let fail = |e: String| SourceError::Config(e);
        let store = Store::open(&self.input).map_err(fail)?;
        let wanted = images(&store, self.platform.as_deref()).map_err(fail)?;
        let mut base = self.base_layers.clone();
        for path in &self.base_images {
            base.extend(base_layers(path).map_err(fail)?);
        }
        // The net build passes the base as layers, not files.
        if !self.base_images.is_empty() || !self.base_layers.is_empty() {
            let layers = wanted.iter().flat_map(|image| &image.layers);
            let summary = BaseImageSummary {
                layers: layers.clone().count(),
                skipped_layers: layers.filter(|layer| from_base(layer, &base)).count(),
            };
            if summary.layers > 0 && summary.skipped_layers == 0 {
                eprintln!(
                    "WARNING: no layer of the image is in --base-image; all {} layer(s) are scanned \
                     (is it the image this one is built on?)",
                    summary.layers
                );
            }
            *self
                .base_summary
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(summary);
        }
        let reader = Reader {
            store,
            top: self.name.clone().unwrap_or_else(|| self.input.clone()),
            several: wanted.len() > 1,
            base,
            extract_containers: self.extract_containers,
            files: 0,
            max_layer_list_entries: MAX_LAYER_LIST_ENTRIES,
        };
        let (sender, receiver) = sync_channel(QUEUE);
        std::thread::Builder::new()
            .name("veripii-image".to_string())
            .spawn(move || {
                let mut reader = reader;
                let done = catch_unwind(AssertUnwindSafe(|| {
                    for image in &wanted {
                        if !reader.image(image, &sender) {
                            return;
                        }
                    }
                }));
                if done.is_err() {
                    let _ = sender.send(Err(SourceError::Config(
                        "the image could not be read to the end".to_string(),
                    )));
                }
            })
            .map_err(SourceError::Io)?;
        Ok(Box::new(receiver.into_iter()))
    }

    fn summarize(&self, summary: &mut ScanSummary) {
        summary.base_image = *self
            .base_summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

/// The layer is one of a base image's, so it is not scanned.
fn from_base(layer: &Layer, base: &HashSet<String>) -> bool {
    layer.diff_id.as_ref().is_some_and(|d| base.contains(d))
}

/// The layers (`diff_id`s) of every platform of an image saved to a file:
/// an image built on it shares them by digest.
pub fn base_layers(path: &Path) -> Result<HashSet<String>, String> {
    let store = Store::open(path)?;
    let mut base = HashSet::new();
    for image in all_images(&store)? {
        base.extend(image.layers.into_iter().filter_map(|l| l.diff_id));
    }
    Ok(base)
}

/// Where the blobs of an image are: entries of a tar file, or files of a
/// folder.
enum Store {
    Tar {
        file: PathBuf,
        /// Name → (offset, size) of each regular file.
        entries: HashMap<String, (u64, u64)>,
    },
    Dir(PathBuf),
}

impl Store {
    fn open(path: &Path) -> Result<Self, String> {
        if path.is_dir() {
            let root = std::fs::canonicalize(path)
                .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
            return Ok(Store::Dir(root));
        }
        let file =
            File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
        let mut archive = tar::Archive::new(BufReader::new(file));
        let mut entries = HashMap::new();
        let mut links = Vec::new();
        let not_tar = || format!("'{}' is not an image archive", path.display());
        for entry in archive.entries_with_seek().map_err(|_| not_tar())? {
            let entry = entry.map_err(|_| not_tar())?;
            let name = clean(&String::from_utf8_lossy(&entry.path_bytes()));
            let kind = entry.header().entry_type();
            if kind.is_file() {
                entries.insert(name, (entry.raw_file_position(), entry.size()));
            } else if kind.is_symlink() || kind.is_hard_link() {
                // `docker save` before Docker 25 links a layer that two
                // images share: `<id>/layer.tar -> ../<other id>/layer.tar`.
                if let Some(target) = entry.link_name_bytes() {
                    let target = String::from_utf8_lossy(&target).into_owned();
                    let target = if kind.is_symlink() {
                        resolve_link(&name, &target)
                    } else {
                        Some(clean(&target))
                    };
                    if let Some(target) = target {
                        links.push((name, target));
                    }
                }
            }
        }
        // Links to links are followed a few times, never in a loop.
        for _ in 0..8 {
            let mut changed = false;
            for (name, target) in &links {
                if !entries.contains_key(name)
                    && let Some(&found) = entries.get(target)
                {
                    entries.insert(name.clone(), found);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Ok(Store::Tar {
            file: path.to_path_buf(),
            entries,
        })
    }

    fn dir_file(root: &Path, name: &str) -> Option<PathBuf> {
        if !safe_name(name) {
            return None;
        }
        let resolved = std::fs::canonicalize(root.join(name)).ok()?;
        (resolved.starts_with(root) && resolved.is_file()).then_some(resolved)
    }

    fn has(&self, name: &str) -> bool {
        match self {
            Store::Tar { entries, .. } => entries.contains_key(name),
            Store::Dir(root) => Self::dir_file(root, name).is_some(),
        }
    }

    fn reader(&self, name: &str) -> Result<Box<dyn Read + Send>, String> {
        let missing = || format!("the image has no '{name}'");
        match self {
            Store::Tar { file, entries } => {
                let (offset, size) = *entries.get(name).ok_or_else(missing)?;
                let mut handle = File::open(file).map_err(|e| e.to_string())?;
                handle
                    .seek(SeekFrom::Start(offset))
                    .map_err(|e| e.to_string())?;
                Ok(Box::new(handle.take(size)))
            }
            Store::Dir(root) => {
                let target = Self::dir_file(root, name).ok_or_else(missing)?;
                let handle = File::open(target).map_err(|_| missing())?;
                Ok(Box::new(handle))
            }
        }
    }

    fn json(&self, name: &str) -> Result<Value, String> {
        let mut text = Vec::new();
        self.reader(name)?
            .take(MAX_JSON_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|e| e.to_string())?;
        if text.len() as u64 > MAX_JSON_BYTES {
            return Err(format!("'{name}' is too large"));
        }
        serde_json::from_slice(&text).map_err(|_| format!("'{name}' is not valid JSON"))
    }

    /// A blob named by its digest, after checking size and digest.
    fn blob_json(&self, digest: &str) -> Result<Value, String> {
        let name = blob_name(digest)?;
        let mut text = Vec::new();
        self.reader(&name)?
            .take(MAX_JSON_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|e| e.to_string())?;
        if text.len() as u64 > MAX_JSON_BYTES {
            return Err(format!("'{name}' is too large"));
        }
        let actual = hex::encode(Sha256::digest(&text));
        if actual != digest[7..] {
            return Err(format!("'{name}' does not match its digest"));
        }
        serde_json::from_slice(&text).map_err(|_| format!("'{name}' is not valid JSON"))
    }
}

/// The entry a symbolic link at `name` points to, inside the archive.
fn resolve_link(name: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        parent_and_name(name)
            .0
            .split('/')
            .filter(|p| !p.is_empty())
            .collect()
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// A relative name without `..`, so a folder layout cannot point outside.
fn safe_name(name: &str) -> bool {
    let path = Path::new(name);
    !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// `sha256:<hex>` → `blobs/sha256/<hex>`.
fn blob_name(digest: &str) -> Result<String, String> {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(format!("blobs/sha256/{hex}"))
        }
        _ => Err(format!("unsupported digest '{digest}'")),
    }
}

fn hash(mut reader: impl Read) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Some(hex::encode(hasher.finalize())),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(_) => return None,
        }
    }
}

/// A normalized relative path inside a tar without `.`, `..`, empty segments,
/// or leading/trailing `/`.
fn clean(name: &str) -> String {
    let mut parts = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

struct Layer {
    /// The blob in the store.
    name: String,
    /// The digest to check, when the layout gives one.
    digest: Option<String>,
    /// The digest of the unpacked layer, from the settings.
    diff_id: Option<String>,
    /// Foreign / nondistributable layer (may be absent after a registry pull).
    foreign: bool,
    /// How the address names the layer.
    short: String,
}

struct Image {
    /// Names the image in addresses when an archive holds several.
    label: String,
    config: Value,
    layers: Vec<Layer>,
}

fn platform_of(config: &Value) -> String {
    let mut platform = format!(
        "{}/{}",
        config["os"].as_str().unwrap_or("unknown"),
        config["architecture"].as_str().unwrap_or("unknown")
    );
    if let Some(variant) = config["variant"].as_str() {
        platform.push('/');
        platform.push_str(variant);
    }
    platform
}

fn matches_platform(wanted: &str, platform: &str) -> bool {
    // `linux/arm64` also picks `linux/arm64/v8`.
    platform == wanted || platform.starts_with(&format!("{wanted}/"))
}

/// Every image in an archive.
fn all_images(store: &Store) -> Result<Vec<Image>, String> {
    let found = if store.has("index.json") {
        oci_images(store)?
    } else if store.has("manifest.json") {
        legacy_images(store)?
    } else {
        return Err(
            "this is not a container image: it has neither index.json nor \
                    manifest.json (save it with `docker save` or `skopeo copy`)"
                .to_string(),
        );
    };
    if found.is_empty() {
        return Err("the image lists no manifests".to_string());
    }
    Ok(found)
}

/// The images in an archive, for one platform.
fn images(store: &Store, wanted: Option<&str>) -> Result<Vec<Image>, String> {
    let mut found = all_images(store)?;
    let platforms: Vec<String> = found.iter().map(|i| platform_of(&i.config)).collect();
    let mut distinct = platforms.clone();
    distinct.sort();
    distinct.dedup();
    match wanted {
        Some(wanted) => {
            let keep: Vec<bool> = platforms
                .iter()
                .map(|p| matches_platform(wanted, p))
                .collect();
            if !keep.contains(&true) {
                return Err(format!(
                    "the image has no platform '{wanted}'; it has: {}",
                    distinct.join(", ")
                ));
            }
            let mut keep = keep.into_iter();
            found.retain(|_| keep.next().unwrap_or(false));
        }
        // An image for several platforms: the first one, as `docker pull`
        // would pick one. Several images of one platform are all read.
        None if distinct.len() > 1 => {
            found.truncate(1);
        }
        None => {}
    }
    Ok(found)
}

fn oci_images(store: &Store) -> Result<Vec<Image>, String> {
    let index = store.json("index.json")?;
    let mut descriptors = Vec::new();
    collect_manifests(store, &index, 0, &mut descriptors)?;
    let mut images = Vec::new();
    for descriptor in descriptors {
        let digest = descriptor["digest"].as_str().unwrap_or_default();
        let manifest = store.blob_json(digest)?;
        let config_digest = manifest["config"]["digest"]
            .as_str()
            .ok_or("a manifest has no settings")?;
        let config = store.blob_json(config_digest)?;
        let diff_ids = diff_ids(&config);
        let mut layers = Vec::new();
        for (i, layer) in manifest["layers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let digest = layer["digest"].as_str().unwrap_or_default().to_string();
            let media = layer["mediaType"].as_str().unwrap_or_default();
            let foreign = media.contains("foreign") || media.contains("nondistributable");
            let name = blob_name(&digest)?;
            layers.push(Layer {
                short: digest[7..19].to_string(),
                name,
                digest: Some(digest),
                diff_id: diff_ids.get(i).cloned(),
                foreign,
            });
        }
        let annotations = &descriptor["annotations"];
        let label = annotations["io.containerd.image.name"]
            .as_str()
            .or_else(|| annotations["org.opencontainers.image.ref.name"].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| digest.get(7..19).unwrap_or(digest).to_string());
        images.push(Image {
            label,
            config,
            layers,
        });
    }
    Ok(images)
}

/// Image manifests named by an index, following nested indexes once.
/// Attestations that `docker buildx` adds are not images.
fn collect_manifests(
    store: &Store,
    index: &Value,
    depth: usize,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    for descriptor in index["manifests"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let media = descriptor["mediaType"].as_str().unwrap_or_default();
        if descriptor["platform"]["os"] == "unknown"
            || descriptor["annotations"]["vnd.docker.reference.type"].is_string()
        {
            continue;
        }
        if media.contains("index") || media.contains("manifest.list") {
            if depth == 0 {
                let digest = descriptor["digest"].as_str().unwrap_or_default();
                collect_manifests(store, &store.blob_json(digest)?, 1, out)?;
            }
        } else {
            out.push(descriptor.clone());
        }
    }
    Ok(())
}

/// `docker save` before Docker 25: `manifest.json` names files.
fn legacy_images(store: &Store) -> Result<Vec<Image>, String> {
    let manifest = store.json("manifest.json")?;
    let mut images = Vec::new();
    for entry in manifest.as_array().map(Vec::as_slice).unwrap_or_default() {
        let config_name = clean(entry["Config"].as_str().ok_or("a manifest has no Config")?);
        let config = store.json(&config_name)?;
        let diff_ids = diff_ids(&config);
        let mut layers = Vec::new();
        for (i, name) in entry["Layers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let name = clean(name.as_str().unwrap_or_default());
            let diff_id: Option<String> = diff_ids.get(i).cloned();
            let short = diff_id
                .as_deref()
                .and_then(|d| d.get(7..19))
                .map(str::to_string)
                .unwrap_or_else(|| format!("layer-{}", i + 1));
            // These archives hold layers unpacked, so the layer's digest is
            // its diff_id. Other names may be compressed: not checked.
            let digest = diff_id.clone().filter(|_| name.ends_with(".tar"));
            layers.push(Layer {
                name,
                digest,
                diff_id,
                foreign: false,
                short,
            });
        }
        let label = entry["RepoTags"][0]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| config_name.clone());
        images.push(Image {
            label,
            config,
            layers,
        });
    }
    Ok(images)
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

/// A layer unpacked: gzip, zstd or a plain tar, told apart by their first
/// bytes rather than by the media type, which tools set differently.
fn unpack(raw: Box<dyn Read + Send>) -> Result<Box<dyn Read + Send>, &'static str> {
    let mut buffered = BufReader::new(raw);
    let head = buffered.fill_buf().map_err(|_| "corrupt")?;
    if head.starts_with(&[0x1f, 0x8b]) {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(buffered)))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Ok(Box::new(ZstdFrames::new(buffered)))
    } else if head.len() >= 262 && &head[257..262] == b"ustar" || head.is_empty() {
        Ok(Box::new(buffered))
    } else {
        Err("unsupported")
    }
}

/// A reader that gives back four bytes already read from `inner`.
struct Peeked<R> {
    head: [u8; 4],
    start: usize,
    inner: R,
}

impl<R: Read> Read for Peeked<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.start < self.head.len() {
            let n = (self.head.len() - self.start).min(buf.len());
            buf[..n].copy_from_slice(&self.head[self.start..self.start + n]);
            self.start += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

/// Every frame of a zstd stream, one after another. `StreamingDecoder`
/// reads one frame, and layers such as `zstd:chunked` hold many, with
/// skippable frames for their own metadata.
pub(crate) struct ZstdFrames<R: Read> {
    source: Option<R>,
    decoder: Option<ruzstd::decoding::StreamingDecoder<Peeked<R>, ruzstd::decoding::FrameDecoder>>,
}

impl<R: Read> ZstdFrames<R> {
    pub(crate) fn new(source: R) -> Self {
        Self {
            source: Some(source),
            decoder: None,
        }
    }

    /// Starts the next frame. False at the end of the stream.
    fn next_frame(&mut self) -> std::io::Result<bool> {
        let bad =
            |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string());
        let Some(mut source) = self.source.take() else {
            return Ok(false);
        };
        loop {
            let mut magic = [0u8; 4];
            let mut got = 0;
            while got < 4 {
                match source.read(&mut magic[got..])? {
                    0 => break,
                    n => got += n,
                }
            }
            if got == 0 {
                return Ok(false);
            }
            if got < 4 {
                return Err(bad("truncated zstd frame"));
            }
            if u32::from_le_bytes(magic) & 0xFFFF_FFF0 == 0x184D_2A50 {
                let mut length = [0u8; 4];
                source.read_exact(&mut length)?;
                let length = u64::from(u32::from_le_bytes(length));
                let skipped = std::io::copy(&mut (&mut source).take(length), &mut std::io::sink())?;
                if skipped != length {
                    return Err(bad("truncated zstd frame"));
                }
                continue;
            }
            let peeked = Peeked {
                head: magic,
                start: 0,
                inner: source,
            };
            let decoder = ruzstd::decoding::StreamingDecoder::new(peeked)
                .map_err(|_| bad("corrupt zstd frame"))?;
            self.decoder = Some(decoder);
            return Ok(true);
        }
    }
}

impl<R: Read> Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(decoder) = self.decoder.as_mut() {
                let n = decoder.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                let decoder = self.decoder.take().expect("decoder is set");
                self.source = Some(decoder.into_inner().inner);
            }
            if !self.next_frame()? {
                return Ok(0);
            }
        }
    }
}

/// What a later layer did to a path.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    Deleted,
    Replaced,
}

impl Fate {
    fn suffix(self) -> &'static str {
        match self {
            Fate::Deleted => " (deleted)",
            Fate::Replaced => " (replaced)",
        }
    }
}

/// What a layer entry does to the files of earlier layers.
enum Change {
    /// A folder: replaces a file of the same name only.
    Dir(String),
    /// A file, link or device: replaces the path and removes what was below.
    Other(String),
    /// `.wh.<name>`: removes the path and what was below.
    Whiteout(String),
    /// `.wh..wh..opq`: removes everything earlier layers had in the folder.
    Opaque(String),
}

fn parent_and_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

fn change_of(path: &str, entry_type: tar::EntryType) -> Option<Change> {
    let (parent, name) = parent_and_name(path);
    let under = |child: &str| {
        if parent.is_empty() {
            child.to_string()
        } else {
            format!("{parent}/{child}")
        }
    };
    if name == ".wh..wh..opq" {
        return Some(Change::Opaque(parent.to_string()));
    }
    if name.starts_with(".wh..wh.") {
        return None;
    }
    if let Some(target) = name.strip_prefix(".wh.") {
        return Some(Change::Whiteout(under(target)));
    }
    if path.is_empty() {
        return None;
    }
    Some(if entry_type.is_dir() {
        Change::Dir(path.to_string())
    } else {
        Change::Other(path.to_string())
    })
}

/// The folders above `path`, the root (`""`) first.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::once("").chain(path.match_indices('/').map(move |(at, _)| &path[..at]))
}

struct Reader {
    store: Store,
    top: PathBuf,
    several: bool,
    base: HashSet<String>,
    extract_containers: bool,
    files: usize,
    max_layer_list_entries: usize,
}

type Sender = SyncSender<Result<ScanUnit, SourceError>>;

impl Reader {
    fn location(&self, address: PathBuf, is_binary: bool) -> Location {
        Location {
            path: address,
            line: None,
            column: None,
            commit_oid: None,
            is_binary,
            container: Some(self.top.clone()),
        }
    }

    fn skip(&self, address: PathBuf, reason: &str) -> ScanUnit {
        ScanUnit::Skipped {
            location: self.location(address, true),
            reason: reason.to_string(),
        }
    }

    /// Reads one image. False when the scanner stopped listening.
    fn image(&mut self, image: &Image, out: &Sender) -> bool {
        let prefix = if self.several {
            format!("{}/", image.label)
        } else {
            String::new()
        };
        for unit in self.settings(image, &prefix) {
            if out.send(Ok(unit)).is_err() {
                return false;
            }
        }
        // Layers of the base image are not read at all: they are not
        // scanned, and what they delete only concerns earlier base layers.
        let from_base: Vec<bool> = image
            .layers
            .iter()
            .map(|l| from_base(l, &self.base))
            .collect();
        // Layers that cannot be read are reported once and left out.
        let mut broken = vec![false; image.layers.len()];
        for (i, layer) in image.layers.iter().enumerate() {
            if from_base[i] {
                continue;
            }
            let skip_reason = match (&layer.digest, self.store.reader(&layer.name)) {
                (_, Err(_)) if layer.foreign => Some("nondistributable"),
                (_, Err(_)) => Some("corrupt"),
                (Some(digest), Ok(raw)) => {
                    (hash(raw).as_deref() != digest.get(7..)).then_some("corrupt")
                }
                (None, Ok(_)) => None,
            };
            if let Some(reason) = skip_reason {
                broken[i] = true;
                let address = join(&self.top, &format!("{prefix}{}", layer.short));
                if out.send(Ok(self.skip(address, reason))).is_err() {
                    return false;
                }
            }
        }
        let mut changes = Vec::with_capacity(image.layers.len());
        for (i, layer) in image.layers.iter().enumerate() {
            let listed = if from_base[i] {
                Ok((Vec::new(), false))
            } else if broken[i] {
                Err("corrupt")
            } else {
                self.changes(layer)
            };
            match listed {
                Ok((list, list_capped)) => {
                    if list_capped {
                        let address = join(&self.top, &format!("{prefix}{}", layer.short));
                        if out.send(Ok(self.skip(address, "limit_entries"))).is_err() {
                            return false;
                        }
                    }
                    changes.push(list);
                }
                Err(reason) => {
                    if !broken[i] {
                        broken[i] = true;
                        let address = join(&self.top, &format!("{prefix}{}", layer.short));
                        if out.send(Ok(self.skip(address, reason))).is_err() {
                            return false;
                        }
                    }
                    changes.push(Vec::new());
                }
            }
        }
        let fates = fates(&changes);
        for (i, layer) in image.layers.iter().enumerate() {
            if broken[i] || from_base[i] {
                continue;
            }
            if !self.layer(layer, &prefix, &fates[i], out) {
                return false;
            }
        }
        true
    }

    /// Environment, labels, entry point and build commands, as text.
    fn settings(&self, image: &Image, prefix: &str) -> Vec<ScanUnit> {
        let config = &image.config["config"];
        let strings = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        let labels: Vec<String> = config["Labels"]
            .as_object()
            .map(|labels| {
                labels
                    .iter()
                    .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        let mut entrypoint = Vec::new();
        for key in ["Entrypoint", "Cmd"] {
            let words = strings(&config[key]);
            if !words.is_empty() {
                entrypoint.push(words.join(" "));
            }
        }
        if let Some(test) = config["Healthcheck"]["Test"].as_array() {
            let words: Vec<&str> = test.iter().filter_map(Value::as_str).collect();
            entrypoint.push(words.join(" "));
        }
        let history: Vec<String> = image.config["history"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|h| h["created_by"].as_str().map(str::to_string))
            .collect();
        [
            ("env", strings(&config["Env"])),
            ("labels", labels),
            ("entrypoint", entrypoint),
            ("history", history),
        ]
        .into_iter()
        .filter(|(_, lines)| !lines.is_empty())
        .map(|(part, lines)| {
            let address = join(&self.top, &format!("{prefix}config ({part})"));
            ScanUnit::Text {
                location: self.location(address, false),
                content: (lines.join("\n") + "\n").into_bytes(),
                added_lines: None,
                csv_header: None,
            }
        })
        .collect()
    }

    /// The entries of a layer, without their content.
    /// Returns the collected entries plus whether non-whiteout entries exceeded
    /// `max_layer_list_entries`. Whiteouts and opaque markers are always kept
    /// past the cap so deleted files in earlier layers are still marked `(deleted)`.
    #[allow(clippy::type_complexity)]
    fn changes(&self, layer: &Layer) -> Result<(Vec<(Change, bool)>, bool), &'static str> {
        let raw = self.store.reader(&layer.name).map_err(|_| "corrupt")?;
        let mut archive = tar::Archive::new(unpack(raw)?);
        let mut list = Vec::new();
        let mut non_whiteout = 0usize;
        let mut capped = false;
        for entry in archive.entries().map_err(|_| "corrupt")? {
            let entry = entry.map_err(|_| "corrupt")?;
            let path = clean(&String::from_utf8_lossy(&entry.path_bytes()));
            let entry_type = entry.header().entry_type();
            let Some(change) = change_of(&path, entry_type) else {
                continue;
            };
            if matches!(change, Change::Whiteout(_) | Change::Opaque(_)) {
                list.push((change, entry_type.is_file()));
            } else if non_whiteout < self.max_layer_list_entries {
                non_whiteout += 1;
                list.push((change, entry_type.is_file()));
            } else {
                capped = true;
            }
        }
        Ok((list, capped))
    }

    /// Scans the files of one layer. False when the scanner stopped.
    fn layer(
        &mut self,
        layer: &Layer,
        prefix: &str,
        fates: &HashMap<String, Fate>,
        out: &Sender,
    ) -> bool {
        let layer_address = join(&self.top, &format!("{prefix}{}", layer.short));
        let mut entries = match self
            .store
            .reader(&layer.name)
            .map_err(|_| "corrupt")
            .and_then(unpack)
        {
            Ok(reader) => tar::Archive::new(reader),
            Err(reason) => return out.send(Ok(self.skip(layer_address, reason))).is_ok(),
        };
        let Ok(iter) = entries.entries() else {
            return out.send(Ok(self.skip(layer_address, "corrupt"))).is_ok();
        };
        for entry in iter {
            let Ok(mut entry) = entry else {
                return out.send(Ok(self.skip(layer_address, "corrupt"))).is_ok();
            };
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = clean(&String::from_utf8_lossy(&entry.path_bytes()));
            if path.is_empty() || parent_and_name(&path).1.starts_with(".wh.") {
                continue;
            }
            self.files += 1;
            if self.files > MAX_FILES {
                let unit = self.skip(self.top.clone(), "limit_entries");
                let _ = out.send(Ok(unit));
                return false;
            }
            let suffix = fates.get(&path).map_or("", |f| f.suffix());
            let base_address = join(&self.top, &format!("{prefix}{}/{path}", layer.short));
            let display_address = if suffix.is_empty() {
                base_address.clone()
            } else {
                join(
                    &self.top,
                    &format!("{prefix}{}/{path}{suffix}", layer.short),
                )
            };
            let size = entry.size();
            let units = self.file(base_address, display_address, size, &mut entry);
            for unit in units {
                if out.send(Ok(unit)).is_err() {
                    return false;
                }
            }
        }
        true
    }

    /// Units for one file of `size` bytes. Only the first bytes of large
    /// or binary files are read: programs make up most of an image.
    fn file(
        &self,
        classify_address: PathBuf,
        display_address: PathBuf,
        size: u64,
        entry: &mut impl Read,
    ) -> Vec<ScanUnit> {
        let mut head = [0u8; 8192];
        let head_len = (size as usize).min(head.len());
        if entry.read_exact(&mut head[..head_len]).is_err() {
            return vec![self.skip(display_address, "corrupt")];
        }
        let head = &head[..head_len];
        let container = is_container(&classify_address, head);
        let text = container || !is_probably_binary(head) || detect_utf16(head).is_some();
        if !text {
            return vec![self.skip(display_address, "binary")];
        }
        if size > MAX_FILE_BYTES {
            return vec![self.skip(display_address, "limit_size")];
        }
        // The whole file, in a buffer of its exact size.
        let mut data = Zeroizing::new(Vec::with_capacity(size as usize));
        data.extend_from_slice(head);
        if (&mut *entry)
            .take(size - head_len as u64)
            .read_to_end(&mut data)
            .is_err()
            || data.len() as u64 != size
        {
            return vec![self.skip(display_address, "corrupt")];
        }
        if container {
            if !self.extract_containers {
                return vec![self.skip(display_address, "containers_off")];
            }
            let base_prefix = classify_address.to_string_lossy().into_owned();
            let display_prefix = display_address.to_string_lossy().into_owned();
            // Archives and databases are normal in an image: what is inside
            // is checked, but the binary.* rules for data files kept in a
            // repository do not apply.
            return expand(&classify_address, None, &data)
                .into_iter()
                .filter(|u| !matches!(u, ScanUnit::BinaryArtifact { .. }))
                .map(|mut unit| {
                    if base_prefix != display_prefix {
                        rewrite_prefix(&mut unit, &base_prefix, &display_prefix);
                    }
                    set_container(&mut unit, &self.top);
                    unit
                })
                .collect();
        }
        let mut unit =
            classify_plain_blob(classify_address, None, std::mem::take(&mut *data), None);
        if display_address != *unit_path(&unit) {
            set_path(&mut unit, display_address);
        }
        set_container(&mut unit, &self.top);
        vec![unit]
    }
}

fn unit_path(unit: &ScanUnit) -> &Path {
    match unit {
        ScanUnit::Text { location, .. }
        | ScanUnit::GitMessage { location, .. }
        | ScanUnit::DiffLines { location, .. }
        | ScanUnit::BinaryArtifact { location, .. }
        | ScanUnit::Skipped { location, .. } => &location.path,
    }
}

fn set_path(unit: &mut ScanUnit, path: PathBuf) {
    match unit {
        ScanUnit::Text { location, .. }
        | ScanUnit::GitMessage { location, .. }
        | ScanUnit::DiffLines { location, .. }
        | ScanUnit::BinaryArtifact { location, .. }
        | ScanUnit::Skipped { location, .. } => location.path = path,
    }
}

fn rewrite_prefix(unit: &mut ScanUnit, from: &str, to: &str) {
    let current = unit_path(unit).to_string_lossy().into_owned();
    if let Some(rest) = current.strip_prefix(from) {
        set_path(unit, PathBuf::from(format!("{to}{rest}")));
    }
}

fn set_container(unit: &mut ScanUnit, top: &Path) {
    match unit {
        ScanUnit::Text { location, .. }
        | ScanUnit::GitMessage { location, .. }
        | ScanUnit::DiffLines { location, .. }
        | ScanUnit::BinaryArtifact { location, .. }
        | ScanUnit::Skipped { location, .. } => location.container = Some(top.to_path_buf()),
    }
}

/// For each layer, the files that a later layer deletes or replaces. The
/// nearest later layer decides: a file replaced, then deleted, is replaced.
fn fates(layers: &[Vec<(Change, bool)>]) -> Vec<HashMap<String, Fate>> {
    // Path → (layer, fate) of the nearest later layer that touched it.
    let mut exact: HashMap<&str, (usize, Fate)> = HashMap::new();
    // Folder → (layer, fate) for everything below it.
    let mut below: HashMap<&str, (usize, Fate)> = HashMap::new();
    let mut out = vec![HashMap::new(); layers.len()];
    for (i, changes) in layers.iter().enumerate().rev() {
        for (change, is_file) in changes {
            let Change::Other(path) = change else {
                continue;
            };
            if !is_file {
                continue;
            }
            let nearest = std::iter::once(exact.get(path.as_str()))
                .chain(ancestors(path).map(|a| below.get(a)))
                .flatten()
                .min_by_key(|(layer, _)| *layer);
            if let Some((_, fate)) = nearest {
                out[i].insert(path.clone(), *fate);
            }
        }
        // Apply whiteouts before creations so same-layer files take precedence
        // over same-layer whiteouts regardless of tar entry order (OCI spec).
        for (change, _) in changes {
            match change {
                Change::Whiteout(path) => {
                    exact.insert(path, (i, Fate::Deleted));
                    below.insert(path, (i, Fate::Deleted));
                }
                Change::Opaque(path) => {
                    below.insert(path, (i, Fate::Deleted));
                }
                Change::Dir(_) | Change::Other(_) => {}
            }
        }
        for (change, _) in changes {
            match change {
                Change::Dir(path) => {
                    exact.insert(path, (i, Fate::Replaced));
                }
                Change::Other(path) => {
                    exact.insert(path, (i, Fate::Replaced));
                    below.insert(path, (i, Fate::Deleted));
                }
                Change::Whiteout(_) | Change::Opaque(_) => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ancestors, clean};

    #[test]
    fn paths_are_cleaned() {
        assert_eq!(clean("./etc/app.conf"), "etc/app.conf");
        assert_eq!(clean("/./etc/"), "etc");
        assert_eq!(clean("etc/./a/../app.conf"), "etc/app.conf");
        assert_eq!(clean("."), "");
    }

    #[test]
    fn same_layer_file_takes_precedence_over_same_layer_whiteout() {
        use super::{Change, Fate, fates};
        let layer0 = vec![(Change::Other("etc/app.conf".to_string()), true)];
        // File appears before whiteout in tar order in layer 1.
        let layer1 = vec![
            (Change::Other("etc/app.conf".to_string()), true),
            (Change::Whiteout("etc/app.conf".to_string()), false),
        ];
        let result = fates(&[layer0, layer1]);
        assert!(matches!(
            result[0].get("etc/app.conf"),
            Some(Fate::Replaced)
        ));
    }

    #[test]
    fn ancestors_start_at_the_root() {
        assert_eq!(ancestors("a/b/c").collect::<Vec<_>>(), ["", "a", "a/b"]);
        assert_eq!(ancestors("a").collect::<Vec<_>>(), [""]);
    }

    #[cfg(unix)]
    #[test]
    fn store_dir_rejects_symlink_outside_layout() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, "{}").unwrap();
        let layout = dir.path().join("oci");
        std::fs::create_dir_all(&layout).unwrap();
        std::os::unix::fs::symlink(&outside, layout.join("index.json")).unwrap();

        let store = super::Store::open(&layout).unwrap();
        assert!(!store.has("index.json"));
        assert!(store.reader("index.json").is_err());
    }

    #[test]
    fn deleted_eml_is_still_opened_as_email_container() {
        use std::collections::HashSet;
        use std::path::{Path, PathBuf};
        use veripii_core::ScanUnit;

        let dir = tempfile::tempdir().unwrap();
        let reader = super::Reader {
            store: super::Store::Dir(dir.path().to_path_buf()),
            top: PathBuf::from("img.tar"),
            base: HashSet::new(),
            extract_containers: true,
            several: false,
            files: 0,
            max_layer_list_entries: super::MAX_LAYER_LIST_ENTRIES,
        };
        let eml = b"From: a@example.com\r\nSubject: Hi\r\n\r\nBody text\r\n";
        let units = reader.file(
            PathBuf::from("img.tar!/layer/mail.eml"),
            PathBuf::from("img.tar!/layer/mail.eml (deleted)"),
            eml.len() as u64,
            &mut std::io::Cursor::new(eml),
        );
        assert!(
            units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, .. }
                    if location.path == Path::new("img.tar!/layer/mail.eml (deleted)!/body")
            )),
            "deleted .eml must be expanded as an email container and keep the (deleted) suffix"
        );
    }

    #[test]
    fn missing_foreign_layer_is_reported_as_nondistributable() {
        use std::collections::HashSet;
        use std::path::PathBuf;
        use veripii_core::ScanUnit;

        let dir = tempfile::tempdir().unwrap();
        let mut reader = super::Reader {
            store: super::Store::Dir(dir.path().to_path_buf()),
            top: PathBuf::from("img.tar"),
            base: HashSet::new(),
            extract_containers: true,
            several: false,
            files: 0,
            max_layer_list_entries: super::MAX_LAYER_LIST_ENTRIES,
        };
        let image = super::Image {
            label: "win".to_string(),
            config: serde_json::json!({}),
            layers: vec![super::Layer {
                name:
                    "blobs/sha256/0000000000000000000000000000000000000000000000000000000000000000"
                        .to_string(),
                digest: Some(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .to_string(),
                ),
                diff_id: None,
                foreign: true,
                short: "000000000000".to_string(),
            }],
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        assert!(reader.image(&image, &tx));
        drop(tx);
        let units: Vec<_> = rx.into_iter().map(|r| r.unwrap()).collect();
        assert!(units.iter().any(
            |u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "nondistributable")
        ));
    }

    fn write_gz_layer(path: &std::path::Path, entries: &[(&str, &[u8])]) {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for &(name, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, name, std::io::Cursor::new(data))
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_buf).unwrap();
        std::fs::write(path, gz.finish().unwrap()).unwrap();
    }

    #[test]
    fn layer_entry_list_limit_keeps_scanning_layer_and_later_layers() {
        use std::collections::HashSet;
        use std::path::PathBuf;
        use veripii_core::ScanUnit;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        write_gz_layer(
            &root.join("layer1.tar.gz"),
            &[
                ("a.txt", b"first@example.com\n"),
                ("b.txt", b"ok\n"),
                ("c.txt", b"ok\n"),
                ("d.txt", b"ok\n"),
            ],
        );
        write_gz_layer(
            &root.join("layer2.tar.gz"),
            &[("e.txt", b"second@example.com\n")],
        );

        let mut reader = super::Reader {
            store: super::Store::Dir(root),
            top: PathBuf::from("img.tar"),
            base: HashSet::new(),
            extract_containers: true,
            several: false,
            files: 0,
            max_layer_list_entries: 2,
        };
        let image = super::Image {
            label: "app".to_string(),
            config: serde_json::json!({}),
            layers: vec![
                super::Layer {
                    name: "layer1.tar.gz".to_string(),
                    digest: None,
                    diff_id: None,
                    foreign: false,
                    short: "layer1".to_string(),
                },
                super::Layer {
                    name: "layer2.tar.gz".to_string(),
                    digest: None,
                    diff_id: None,
                    foreign: false,
                    short: "layer2".to_string(),
                },
            ],
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        assert!(reader.image(&image, &tx));
        drop(tx);
        let units: Vec<_> = rx.into_iter().map(|r| r.unwrap()).collect();
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { content, .. } if String::from_utf8_lossy(content).contains("first@example.com")
        )));
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { content, .. } if String::from_utf8_lossy(content).contains("second@example.com")
        )));
        assert!(
            units.iter().any(
                |u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "limit_entries")
            )
        );
    }

    #[test]
    fn skipped_binary_does_not_block_later_env_file_in_same_layer() {
        use std::collections::HashSet;
        use std::path::PathBuf;
        use veripii_core::ScanUnit;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let big_bin = vec![0u8; 64 * 1024];
        write_gz_layer(
            &root.join("layer1.tar.gz"),
            &[
                ("model.bin", &big_bin),
                ("app/.env", b"USER_EMAIL=ops@example.com\n"),
            ],
        );

        let mut reader = super::Reader {
            store: super::Store::Dir(root),
            top: PathBuf::from("img.tar"),
            base: HashSet::new(),
            extract_containers: true,
            several: false,
            files: 0,
            max_layer_list_entries: super::MAX_LAYER_LIST_ENTRIES,
        };
        let image = super::Image {
            label: "app".to_string(),
            config: serde_json::json!({}),
            layers: vec![super::Layer {
                name: "layer1.tar.gz".to_string(),
                digest: None,
                diff_id: None,
                foreign: false,
                short: "layer1".to_string(),
            }],
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        assert!(reader.image(&image, &tx));
        drop(tx);
        let units: Vec<_> = rx.into_iter().map(|r| r.unwrap()).collect();
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Text { content, .. } if String::from_utf8_lossy(content).contains("ops@example.com")
        )));
    }

    #[test]
    fn layer_entry_list_limit_keeps_collecting_whiteouts_past_cap() {
        use std::collections::HashSet;
        use std::path::PathBuf;
        use veripii_core::ScanUnit;

        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        write_gz_layer(
            &root.join("layer1.tar.gz"),
            &[("secret.txt", b"secret@example.com\n")],
        );
        write_gz_layer(
            &root.join("layer2.tar.gz"),
            &[
                ("a.txt", b"ok\n"),
                ("b.txt", b"ok\n"),
                ("c.txt", b"ok\n"),
                (".wh.secret.txt", b""),
            ],
        );

        let mut reader = super::Reader {
            store: super::Store::Dir(root),
            top: PathBuf::from("img.tar"),
            base: HashSet::new(),
            extract_containers: true,
            several: false,
            files: 0,
            max_layer_list_entries: 2,
        };
        let image = super::Image {
            label: "app".to_string(),
            config: serde_json::json!({}),
            layers: vec![
                super::Layer {
                    name: "layer1.tar.gz".to_string(),
                    digest: None,
                    diff_id: None,
                    foreign: false,
                    short: "layer1".to_string(),
                },
                super::Layer {
                    name: "layer2.tar.gz".to_string(),
                    digest: None,
                    diff_id: None,
                    foreign: false,
                    short: "layer2".to_string(),
                },
            ],
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        assert!(reader.image(&image, &tx));
        drop(tx);
        let units: Vec<_> = rx.into_iter().map(|r| r.unwrap()).collect();
        assert!(
            units.iter().any(|u| matches!(
                u,
                ScanUnit::Text { location, .. }
                    if location.path.to_string_lossy().ends_with("secret.txt (deleted)")
            )),
            "whiteout past the entry-listing cap must still mark earlier file as (deleted)"
        );
        assert!(
            units.iter().any(
                |u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "limit_entries")
            )
        );
    }
}
