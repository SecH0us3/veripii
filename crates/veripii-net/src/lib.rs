#![forbid(unsafe_code)]
//! Network access for the `veripii-net` build: `veripii scan image
//! <reference>` downloads an image from an OCI or Docker registry and hands
//! it to `ImageSource`, which reads it as an image saved to a folder.
//!
//! The default `veripii` build does not depend on this crate, so it has no
//! network code at all.

mod auth;
mod client;
mod pull;
mod reference;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tempfile::TempDir;
use veripii_core::{BaseImageSummary, ScanSummary, ScanUnit, Source, SourceError};
use veripii_sources::ImageSource;

pub use auth::{EnvFn, process_env};
pub use pull::MAX_IMAGE_BYTES;
pub use reference::Reference;

use client::Client;

/// What to scan: an image in a registry or one saved to a file.
#[derive(Clone, Debug)]
pub enum ImageTarget {
    Registry(String),
    File(PathBuf),
}

/// `ImageSource` for an image in a registry, and for `--base-image` given
/// as a reference: the base's layers are read from its manifests and
/// settings, and the image's copies of them are not downloaded.
pub struct NetImageSource {
    target: ImageTarget,
    base_images: Vec<String>,
    platform: Option<String>,
    extract_containers: bool,
    env: EnvFn,
    /// What the `ImageSource` made by `stream` counted for the summary.
    base_summary: Mutex<Option<BaseImageSummary>>,
}

impl NetImageSource {
    pub fn new(target: ImageTarget) -> Self {
        Self {
            target,
            base_images: Vec::new(),
            platform: None,
            extract_containers: true,
            env: process_env(),
            base_summary: Mutex::new(None),
        }
    }

    /// Files or references; an existing path is read as a file.
    pub fn with_base_images(mut self, base_images: Vec<String>) -> Self {
        self.base_images = base_images;
        self
    }

    pub fn with_platform(mut self, platform: Option<String>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_extract_containers(mut self, extract_containers: bool) -> Self {
        self.extract_containers = extract_containers;
        self
    }

    /// Where credentials and settings are read from, instead of the
    /// process environment.
    pub fn with_env(mut self, env: EnvFn) -> Self {
        self.env = env;
        self
    }

    /// Layers of the base images. `platform` narrows a base in a registry
    /// to the platform being scanned.
    fn base_layers(&self, platform: Option<&str>) -> Result<HashSet<String>, String> {
        let mut layers = HashSet::new();
        for base in &self.base_images {
            let path = Path::new(base);
            if path.exists() {
                layers.extend(veripii_sources::image::base_layers(path)?);
                continue;
            }
            if looks_like_file(base) {
                return Err(format!("--base-image '{base}' does not exist"));
            }
            let reference = Reference::parse(base).map_err(|e| {
                format!("--base-image '{base}' is neither a file nor an image reference ({e})")
            })?;
            let mut client = Client::new(reference, &self.env)?;
            layers.extend(pull::layers_of(&mut client, platform)?);
        }
        Ok(layers)
    }
}

/// A name that is meant as a saved image, not a reference: `app.tar` would
/// otherwise be `docker.io/library/app.tar`.
fn looks_like_file(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [".tar", ".tar.gz", ".tgz"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Keeps the downloaded image until the scan has read it.
struct KeepDir<I> {
    units: I,
    _dir: TempDir,
}

impl<I: Iterator> Iterator for KeepDir<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.units.next()
    }
}

impl NetImageSource {
    /// `ImageSource` counts the base layers in `stream`; the count is kept
    /// here because that source does not live until the report is written.
    fn keep_summary(&self, source: &ImageSource) {
        let mut summary = ScanSummary::default();
        source.summarize(&mut summary);
        *self
            .base_summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = summary.base_image;
    }
}

impl Source for NetImageSource {
    fn name(&self) -> &'static str {
        "image"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let fail = SourceError::Config;
        match &self.target {
            ImageTarget::File(path) => {
                let source = ImageSource::new(path.clone())
                    .with_base_layers(self.base_layers(self.platform.as_deref()).map_err(fail)?)
                    .with_platform(self.platform.clone())
                    .with_extract_containers(self.extract_containers);
                let units = source.stream()?;
                self.keep_summary(&source);
                Ok(units)
            }
            ImageTarget::Registry(text) => {
                // `scan image app.tar` or `scan image ./app`: a saved image.
                if Path::new(text).exists() || looks_like_file(text) {
                    return Err(fail(format!(
                        "'{text}' names a file or folder, not an image in a registry: use \
                         --input {text} (for an image of that name, give the registry too, \
                         such as docker.io/{text})"
                    )));
                }
                let reference = Reference::parse(text).map_err(fail)?;
                let mut client = Client::new(reference, &self.env).map_err(fail)?;
                let resolved =
                    pull::resolve(&mut client, self.platform.as_deref()).map_err(fail)?;
                let base = self.base_layers(Some(&resolved.platform)).map_err(fail)?;
                let pulled = pull::download(&mut client, resolved, &base).map_err(fail)?;
                let source = ImageSource::new(pulled.dir.path().to_path_buf())
                    .with_name(PathBuf::from(&pulled.name))
                    .with_base_layers(base)
                    .with_extract_containers(self.extract_containers);
                let units = source.stream()?;
                self.keep_summary(&source);
                Ok(Box::new(KeepDir {
                    units,
                    _dir: pulled.dir,
                }))
            }
        }
    }

    fn summarize(&self, summary: &mut ScanSummary) {
        summary.base_image = *self
            .base_summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}
