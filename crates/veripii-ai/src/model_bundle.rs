use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType, Header};
use thiserror::Error;

use crate::bundle::{BundleError, MAX_PAYLOAD_BYTES, sha256_hex};

const MANIFEST_FILE_NAME: &str = "manifest.json";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

#[derive(Debug, Error)]
pub enum ModelBundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bundle error: {0}")]
    Bundle(#[from] BundleError),
    #[error("invalid manifest JSON: {0}")]
    ManifestJson(#[from] serde_json::Error),
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("unsafe or invalid archive entry path '{0}'")]
    UnsafePath(String),
    #[error("duplicate archive entry '{0}'")]
    DuplicateEntry(String),
    #[error("unsupported archive entry type for '{0}'")]
    UnsupportedEntryType(String),
    #[error("unexpected file in bundle: '{0}'")]
    UnexpectedFile(String),
    #[error("missing required file in bundle: '{0}'")]
    MissingFile(String),
    #[error("bundle payload size {size} bytes exceeds maximum {limit} bytes")]
    PayloadTooLarge { size: u64, limit: u64 },
    #[error("SHA-256 mismatch for '{file}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        file: String,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInputs {
    pub input_ids: String,
    #[serde(default)]
    pub attention_mask: Option<String>,
    #[serde(default)]
    pub token_type_ids: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelManifest {
    pub schema_version: u32,
    pub model_id: String,
    pub max_seq_len: usize,
    pub model_file: String,
    pub tokenizer_file: String,
    pub model_sha256: String,
    pub tokenizer_sha256: String,
    pub inputs: ModelInputs,
    pub output: String,
    pub id2label: BTreeMap<usize, String>,
    #[serde(default)]
    pub rule_labels: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub category_labels: BTreeMap<String, Vec<String>>,
}

impl ModelManifest {
    pub fn validate(&self) -> Result<(), ModelBundleError> {
        if self.schema_version != 1 {
            return Err(ModelBundleError::InvalidManifest(format!(
                "unsupported schema_version {} (expected 1)",
                self.schema_version
            )));
        }

        validate_model_id(&self.model_id)?;

        if !(8..=512).contains(&self.max_seq_len) {
            return Err(ModelBundleError::InvalidManifest(format!(
                "max_seq_len {} out of allowed range 8..=512",
                self.max_seq_len
            )));
        }

        validate_flat_filename(&self.model_file, "model_file")?;
        validate_flat_filename(&self.tokenizer_file, "tokenizer_file")?;
        if self.model_file == MANIFEST_FILE_NAME || self.tokenizer_file == MANIFEST_FILE_NAME {
            return Err(ModelBundleError::InvalidManifest(
                "model_file and tokenizer_file must not be 'manifest.json'".to_string(),
            ));
        }
        if self.model_file == self.tokenizer_file {
            return Err(ModelBundleError::InvalidManifest(
                "model_file and tokenizer_file must be distinct".to_string(),
            ));
        }

        validate_sha256_hex(&self.model_sha256, "model_sha256")?;
        validate_sha256_hex(&self.tokenizer_sha256, "tokenizer_sha256")?;

        if self.inputs.input_ids.trim().is_empty() {
            return Err(ModelBundleError::InvalidManifest(
                "inputs.input_ids must not be empty".to_string(),
            ));
        }
        if let Some(mask) = &self.inputs.attention_mask
            && mask.trim().is_empty()
        {
            return Err(ModelBundleError::InvalidManifest(
                "inputs.attention_mask must not be empty when specified".to_string(),
            ));
        }
        if let Some(tt) = &self.inputs.token_type_ids
            && tt.trim().is_empty()
        {
            return Err(ModelBundleError::InvalidManifest(
                "inputs.token_type_ids must not be empty when specified".to_string(),
            ));
        }
        if self.output.trim().is_empty() {
            return Err(ModelBundleError::InvalidManifest(
                "output must not be empty".to_string(),
            ));
        }

        if self.id2label.is_empty() {
            return Err(ModelBundleError::InvalidManifest(
                "id2label must not be empty".to_string(),
            ));
        }
        for (idx, expected_idx) in self.id2label.keys().zip(0..self.id2label.len()) {
            if *idx != expected_idx {
                return Err(ModelBundleError::InvalidManifest(format!(
                    "id2label keys must be contiguous 0..{}; missing {expected_idx}",
                    self.id2label.len()
                )));
            }
        }
        let mut known_labels: BTreeSet<&str> = BTreeSet::new();
        for label in self.id2label.values() {
            if label.trim().is_empty() {
                return Err(ModelBundleError::InvalidManifest(
                    "id2label values must not be empty".to_string(),
                ));
            }
            if !known_labels.insert(label.as_str()) {
                return Err(ModelBundleError::InvalidManifest(format!(
                    "duplicate label '{label}' in id2label"
                )));
            }
        }

        validate_label_map(&self.rule_labels, "rule_labels", &known_labels)?;
        validate_label_map(&self.category_labels, "category_labels", &known_labels)?;

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct LoadedModelBundle {
    pub manifest: ModelManifest,
    pub model_bytes: Vec<u8>,
    pub tokenizer_bytes: Vec<u8>,
    pub bundle_sha256: String,
}

impl LoadedModelBundle {
    pub fn load_from_path(path: &Path) -> Result<Self, ModelBundleError> {
        #[cfg(unix)]
        {
            let file = open_nonblocking(path)?;
            let meta = file.metadata()?;
            if meta.is_dir() {
                drop(file);
                return Self::load_from_dir(path);
            }
            let bytes = read_opened_regular_file(file, path, MAX_PAYLOAD_BYTES)?;
            Self::load_from_archive_bytes(&bytes)
        }
        #[cfg(not(unix))]
        {
            let meta = fs::metadata(path)?;
            if meta.is_dir() {
                return Self::load_from_dir(path);
            }
            let file = open_nonblocking(path)?;
            let bytes = read_opened_regular_file(file, path, MAX_PAYLOAD_BYTES)?;
            Self::load_from_archive_bytes(&bytes)
        }
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, ModelBundleError> {
        let manifest_path = dir.join(MANIFEST_FILE_NAME);
        let manifest_bytes = read_regular_file(&manifest_path, MAX_MANIFEST_BYTES)?;
        let manifest: ModelManifest = serde_json::from_slice(&manifest_bytes)?;
        manifest.validate()?;

        let model_bytes = read_regular_file(&dir.join(&manifest.model_file), MAX_PAYLOAD_BYTES)?;
        verify_bytes_sha256(&manifest.model_file, &model_bytes, &manifest.model_sha256)?;

        let tokenizer_bytes =
            read_regular_file(&dir.join(&manifest.tokenizer_file), MAX_PAYLOAD_BYTES)?;
        verify_bytes_sha256(
            &manifest.tokenizer_file,
            &tokenizer_bytes,
            &manifest.tokenizer_sha256,
        )?;

        let total = (manifest_bytes.len() as u64)
            .saturating_add(model_bytes.len() as u64)
            .saturating_add(tokenizer_bytes.len() as u64);
        if total > MAX_PAYLOAD_BYTES {
            return Err(ModelBundleError::PayloadTooLarge {
                size: total,
                limit: MAX_PAYLOAD_BYTES,
            });
        }

        let bundle_sha256 = compute_bundle_digest(&manifest_bytes, &model_bytes, &tokenizer_bytes);

        Ok(Self {
            manifest,
            model_bytes,
            tokenizer_bytes,
            bundle_sha256,
        })
    }

    pub fn load_from_archive_bytes(bytes: &[u8]) -> Result<Self, ModelBundleError> {
        Self::load_from_archive_bytes_with_limit(bytes, MAX_PAYLOAD_BYTES)
    }

    pub(crate) fn load_from_archive_bytes_with_limit(
        bytes: &[u8],
        max_payload_bytes: u64,
    ) -> Result<Self, ModelBundleError> {
        if bytes.len() as u64 > max_payload_bytes {
            return Err(ModelBundleError::PayloadTooLarge {
                size: bytes.len() as u64,
                limit: max_payload_bytes,
            });
        }

        let bundle_sha256 = sha256_hex(bytes);

        let tar_bytes: Vec<u8> = if bytes.starts_with(&GZIP_MAGIC) {
            let decoder = GzDecoder::new(Cursor::new(bytes));
            let mut limited = decoder.take(max_payload_bytes + 1);
            let mut out = Vec::new();
            limited.read_to_end(&mut out)?;
            if out.len() as u64 > max_payload_bytes {
                return Err(ModelBundleError::PayloadTooLarge {
                    size: out.len() as u64,
                    limit: max_payload_bytes,
                });
            }
            out
        } else {
            bytes.to_vec()
        };

        let mut archive = Archive::new(Cursor::new(&tar_bytes));
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut total_unpacked: u64 = 0;

        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let raw_path = entry.path()?.to_string_lossy().into_owned();
            let entry_type = entry.header().entry_type();
            if entry_type != EntryType::Regular || entry.link_name()?.is_some() {
                return Err(ModelBundleError::UnsupportedEntryType(raw_path));
            }

            let name = normalize_and_validate_archive_path(&raw_path)?;
            if files.contains_key(&name) {
                return Err(ModelBundleError::DuplicateEntry(name));
            }

            let entry_size = entry.header().size()?;
            total_unpacked = total_unpacked.saturating_add(entry_size);
            if total_unpacked > max_payload_bytes {
                return Err(ModelBundleError::PayloadTooLarge {
                    size: total_unpacked,
                    limit: max_payload_bytes,
                });
            }

            let mut data = Vec::with_capacity(usize::try_from(entry_size).unwrap_or(0).min(65536));
            let mut limited = (&mut entry).take(max_payload_bytes + 1);
            limited.read_to_end(&mut data)?;
            if data.len() as u64 > max_payload_bytes {
                return Err(ModelBundleError::PayloadTooLarge {
                    size: data.len() as u64,
                    limit: max_payload_bytes,
                });
            }

            files.insert(name, data);
        }

        let manifest_bytes = files
            .remove(MANIFEST_FILE_NAME)
            .ok_or_else(|| ModelBundleError::MissingFile(MANIFEST_FILE_NAME.to_string()))?;
        if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(ModelBundleError::PayloadTooLarge {
                size: manifest_bytes.len() as u64,
                limit: MAX_MANIFEST_BYTES,
            });
        }

        let manifest: ModelManifest = serde_json::from_slice(&manifest_bytes)?;
        manifest.validate()?;

        let model_bytes = files
            .remove(&manifest.model_file)
            .ok_or_else(|| ModelBundleError::MissingFile(manifest.model_file.clone()))?;
        let tokenizer_bytes = files
            .remove(&manifest.tokenizer_file)
            .ok_or_else(|| ModelBundleError::MissingFile(manifest.tokenizer_file.clone()))?;

        if let Some((unexpected, _)) = files.into_iter().next() {
            return Err(ModelBundleError::UnexpectedFile(unexpected));
        }

        verify_bytes_sha256(&manifest.model_file, &model_bytes, &manifest.model_sha256)?;
        verify_bytes_sha256(
            &manifest.tokenizer_file,
            &tokenizer_bytes,
            &manifest.tokenizer_sha256,
        )?;

        Ok(Self {
            manifest,
            model_bytes,
            tokenizer_bytes,
            bundle_sha256,
        })
    }
}

pub fn pack_dir_to_tar(dir: &Path) -> Result<Vec<u8>, ModelBundleError> {
    let manifest_bytes = read_regular_file(&dir.join(MANIFEST_FILE_NAME), MAX_MANIFEST_BYTES)?;
    let manifest: ModelManifest = serde_json::from_slice(&manifest_bytes)?;
    manifest.validate()?;

    let model_bytes = read_regular_file(&dir.join(&manifest.model_file), MAX_PAYLOAD_BYTES)?;
    verify_bytes_sha256(&manifest.model_file, &model_bytes, &manifest.model_sha256)?;

    let tokenizer_bytes =
        read_regular_file(&dir.join(&manifest.tokenizer_file), MAX_PAYLOAD_BYTES)?;
    verify_bytes_sha256(
        &manifest.tokenizer_file,
        &tokenizer_bytes,
        &manifest.tokenizer_sha256,
    )?;

    let mut entries: BTreeMap<&str, &[u8]> = BTreeMap::new();
    entries.insert(MANIFEST_FILE_NAME, &manifest_bytes);
    entries.insert(&manifest.model_file, &model_bytes);
    entries.insert(&manifest.tokenizer_file, &tokenizer_bytes);

    let mut builder = Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, name, data)?;
    }
    Ok(builder.into_inner()?)
}

fn validate_label_map(
    map: &BTreeMap<String, Vec<String>>,
    field: &str,
    known_labels: &BTreeSet<&str>,
) -> Result<(), ModelBundleError> {
    for (key, labels) in map {
        if key.trim().is_empty() {
            return Err(ModelBundleError::InvalidManifest(format!(
                "{field} keys must not be empty"
            )));
        }
        if labels.is_empty() {
            return Err(ModelBundleError::InvalidManifest(format!(
                "{field}['{key}'] must not be empty"
            )));
        }
        let mut seen = BTreeSet::new();
        for label in labels {
            if !known_labels.contains(label.as_str()) {
                return Err(ModelBundleError::InvalidManifest(format!(
                    "{field}['{key}'] references unknown label '{label}'"
                )));
            }
            if !seen.insert(label.as_str()) {
                return Err(ModelBundleError::InvalidManifest(format!(
                    "{field}['{key}'] contains duplicate label '{label}'"
                )));
            }
        }
    }
    Ok(())
}

fn validate_model_id(id: &str) -> Result<(), ModelBundleError> {
    if id.is_empty()
        || id.len() > 128
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(ModelBundleError::InvalidManifest(format!(
            "invalid model_id '{id}'"
        )));
    }
    Ok(())
}

fn validate_flat_filename(name: &str, field: &str) -> Result<(), ModelBundleError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name == "."
    {
        return Err(ModelBundleError::InvalidManifest(format!(
            "{field} '{name}' must be a single safe filename without '/' or '..'"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(hex_str: &str, field: &str) -> Result<(), ModelBundleError> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ModelBundleError::InvalidManifest(format!(
            "{field} must be a 64-character hex SHA-256 digest"
        )));
    }
    Ok(())
}

fn normalize_and_validate_archive_path(raw: &str) -> Result<String, ModelBundleError> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed == "."
    {
        return Err(ModelBundleError::UnsafePath(raw.to_string()));
    }
    Ok(trimmed.to_string())
}

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, target_os = "linux"))]
const UNIX_O_NONBLOCK: i32 = 0o4000;

fn open_nonblocking(path: &Path) -> Result<File, ModelBundleError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NONBLOCK);
    }
    Ok(opts.open(path)?)
}

fn read_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ModelBundleError> {
    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(ModelBundleError::UnsupportedEntryType(
            path.display().to_string(),
        ));
    }
    let file = open_nonblocking(path)?;
    read_opened_regular_file(file, path, max_bytes)
}

fn read_opened_regular_file(
    file: File,
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, ModelBundleError> {
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ModelBundleError::UnsupportedEntryType(
            path.display().to_string(),
        ));
    }
    let meta_len = meta.len();
    if meta_len > max_bytes {
        return Err(ModelBundleError::PayloadTooLarge {
            size: meta_len,
            limit: max_bytes,
        });
    }
    let mut out = Vec::with_capacity(usize::try_from(meta_len).unwrap_or(0));
    file.take(max_bytes + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(ModelBundleError::PayloadTooLarge {
            size: out.len() as u64,
            limit: max_bytes,
        });
    }
    Ok(out)
}

fn verify_bytes_sha256(
    file: &str,
    data: &[u8],
    expected_hex: &str,
) -> Result<(), ModelBundleError> {
    let actual = sha256_hex(data);
    let expected_norm = expected_hex.trim().to_ascii_lowercase();
    if !constant_time_eq(actual.as_bytes(), expected_norm.as_bytes()) {
        return Err(ModelBundleError::ChecksumMismatch {
            file: file.to_string(),
            expected: expected_norm,
            actual,
        });
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn compute_bundle_digest(manifest: &[u8], model: &[u8], tokenizer: &[u8]) -> String {
    let mut hasher = Sha256::new();
    for part in [manifest, model, tokenizer] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> ModelManifest {
        let mut id2label = BTreeMap::new();
        id2label.insert(0, "O".to_string());
        id2label.insert(1, "B-PER".to_string());

        let mut rule_labels = BTreeMap::new();
        rule_labels.insert("pii.person_name".to_string(), vec!["B-PER".to_string()]);

        ModelManifest {
            schema_version: 1,
            model_id: "test-ner".to_string(),
            max_seq_len: 16,
            model_file: "model.onnx".to_string(),
            tokenizer_file: "tokenizer.json".to_string(),
            model_sha256: "a".repeat(64),
            tokenizer_sha256: "b".repeat(64),
            inputs: ModelInputs {
                input_ids: "input_ids".to_string(),
                attention_mask: None,
                token_type_ids: None,
            },
            output: "logits".to_string(),
            id2label,
            rule_labels,
            category_labels: BTreeMap::new(),
        }
    }

    #[test]
    fn rejects_empty_label_list_duplicate_labels_and_duplicate_id2label_values() {
        // 1. Empty list in rule_labels
        let mut m1 = sample_manifest();
        m1.rule_labels.insert("pii.empty".to_string(), vec![]);
        assert!(matches!(
            m1.validate(),
            Err(ModelBundleError::InvalidManifest(_))
        ));

        // 2. Empty list in category_labels
        let mut m2 = sample_manifest();
        m2.category_labels.insert("pii".to_string(), vec![]);
        assert!(matches!(
            m2.validate(),
            Err(ModelBundleError::InvalidManifest(_))
        ));

        // 3. Duplicate label inside rule_labels list
        let mut m3 = sample_manifest();
        m3.rule_labels.insert(
            "pii.dup".to_string(),
            vec!["B-PER".to_string(), "B-PER".to_string()],
        );
        assert!(matches!(
            m3.validate(),
            Err(ModelBundleError::InvalidManifest(_))
        ));

        // 4. Duplicate value in id2label
        let mut m4 = sample_manifest();
        m4.id2label.insert(2, "B-PER".to_string());
        assert!(matches!(
            m4.validate(),
            Err(ModelBundleError::InvalidManifest(_))
        ));
    }

    #[test]
    fn load_from_path_rejects_oversized_external_bundle_without_scanning() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let oversized = 513 * 1024 * 1024;
        tmp.as_file().set_len(oversized).unwrap();

        let err = LoadedModelBundle::load_from_path(tmp.path()).unwrap_err();
        assert!(matches!(
            err,
            ModelBundleError::PayloadTooLarge {
                size,
                limit,
            } if size == oversized && limit == MAX_PAYLOAD_BYTES
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_from_path_rejects_fifo_and_atomic_symlink_swap_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("bundle.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(status.success());

        // 1. Direct FIFO path fails immediately with UnsupportedEntryType.
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_clone = fifo_path.clone();
        std::thread::spawn(move || {
            let res = LoadedModelBundle::load_from_path(&fifo_clone);
            let _ = tx.send(res);
        });
        let err = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("load_from_path blocked on FIFO")
            .unwrap_err();
        assert!(matches!(err, ModelBundleError::UnsupportedEntryType(_)));

        // 2. Atomic symlink swap between regular file and FIFO never blocks.
        let reg_path = dir.path().join("regular.tar");
        fs::write(&reg_path, b"not-a-valid-tar").unwrap();
        let link_path = dir.path().join("active.tar");
        symlink(&reg_path, &link_path).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let dir_bg = dir.path().to_path_buf();
        let reg_bg = reg_path.clone();
        let fifo_bg = fifo_path.clone();
        let link_bg = link_path.clone();
        let swapper = std::thread::spawn(move || {
            let mut use_fifo = true;
            let mut idx = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                let tmp_link = dir_bg.join(format!("tmp-link-{idx}"));
                idx = idx.wrapping_add(1);
                let target = if use_fifo { &fifo_bg } else { &reg_bg };
                if symlink(target, &tmp_link).is_ok() {
                    let _ = fs::rename(&tmp_link, &link_bg);
                }
                use_fifo = !use_fifo;
            }
        });

        let start = Instant::now();
        for _ in 0..100 {
            let (tx, rx) = std::sync::mpsc::channel();
            let p = link_path.clone();
            std::thread::spawn(move || {
                let _ = tx.send(LoadedModelBundle::load_from_path(&p));
            });
            let res = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("load_from_path blocked during atomic symlink swap");
            assert!(res.is_err());
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
    }
}
