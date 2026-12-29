//! Opens archives, office files and databases in memory, so data inside them is scanned.
//!
//! Nothing is written to disk: names from an archive are only used as addresses
//! (`report.zip!/data.xlsx!/Sheet1`). Every limit counts bytes actually read,
//! archive headers are not trusted. Whatever cannot be read becomes `Skipped`.

pub(crate) mod arrow;
pub(crate) mod avro;
mod bson;
mod datalake;
mod ds_store;
mod dump_sink;
mod har;
pub(crate) mod image_meta;
mod mail;
mod notebook;
pub(crate) mod ocr;
mod office;
mod ole;
pub(crate) mod orc;
#[cfg(feature = "parquet")]
mod parquet;
mod pcap;
#[cfg(feature = "pdf")]
pub(crate) mod pdf;
mod pg_dump;
mod rar;
mod redis_rdb;
mod sevenz;
mod sqlite;
mod sqlite_pages;
mod tfstate;
mod video_meta;
mod zip_hidden;

use std::io::{Cursor, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use veripii_core::{Location, ScanUnit};
use zeroize::Zeroizing;

use crate::binary::{classify_plain_blob, detect_dangerous_binary};
use crate::fs::is_ignored_dir_or_file;

/// Largest archive or document that is read into memory.
pub(crate) const MAX_CONTAINER_BYTES: u64 = 512 * 1024 * 1024;
/// Containers inside containers.
const MAX_DEPTH: usize = 3;
/// Entries per top-level file, nested ones included.
const MAX_ENTRIES: usize = 10_000;
/// Compiled binary/font entries skipped inside a single code package before giving up.
const MAX_CODE_PACKAGE_SKIPPED: usize = 100_000;
/// Bytes unpacked per top-level file, nested ones included.
const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RATIO: u64 = 100;
/// Small files may compress better than `MAX_RATIO` without being a bomb.
const RATIO_FLOOR_BYTES: u64 = 10 * 1024 * 1024;
/// Memory for the xz dictionary: `xz -9` needs 64 MB, larger ones are refused.
const XZ_MEMORY_KB: u32 = 256 * 1024;
/// Table rows are handed to the scanner in pieces of about this size.
const CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Packages of program code, not of user data.
const CODE_PACKAGES: &[&str] = &[
    "jar", "war", "ear", "aar", "apk", "aab", "ipa", "whl", "egg", "nupkg", "vsix", "xpi", "jmod",
];

/// OpenJDK JMOD file header (`JM`, major version 1, minor version 0) written
/// immediately before the ZIP stream (`jdk.internal.jmod.JmodFile`).
const JMOD_MAGIC: &[u8] = b"JM\x01\x00";

/// Compiled bytecode, native binaries, and font assets inside a `CodePackage`:
/// silently skipped instead of emitting `Skipped("binary")`.
const CODE_PACKAGE_BINARY_EXTENSIONS: &[&str] = &[
    "class", "dex", "so", "dylib", "dll", "pyc", "pyo", "o", "a", "wasm", "ttf", "otf", "woff",
    "woff2",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Zip,
    /// A ZIP-based code package (`.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.ipa`, `.whl`, `.egg`, `.nupkg`, `.vsix`, `.xpi`, `.jmod`).
    CodePackage,
    SevenZ,
    Rar,
    Gzip,
    /// zstd, xz and bzip2: one compressed file, often a TAR.
    Zstd,
    Xz,
    Bzip2,
    Tar,
    Sqlite,
    /// A SQLite write-ahead log (`-wal`): recent page versions.
    SqliteWal,
    /// A SQLite rollback journal (`-journal`): old page versions.
    SqliteJournal,
    Parquet,
    Avro,
    Orc,
    Arrow,
    Pdf,
    /// An OLE compound file inside an office file or archive (`oleObject1.bin`).
    Ole,
    /// Named like a SQLite database but without its header: encrypted or other.
    OtherDatabase,
    /// An e-mail message (`.eml`).
    Email,
    /// Messages one after another, each after a `From ` line (`.mbox`).
    Mailbox,
    /// An Outlook message: an OLE compound file named `.msg`.
    OutlookMessage,
    /// A Jupyter Notebook (`.ipynb`).
    Notebook,
    /// An HTTP Archive (`.har`).
    Har,
    /// A Terraform state file (`.tfstate`, `.tfstate.backup`).
    TfState,
    /// A PostgreSQL custom-format dump (`PGDMP`).
    PgDump,
    /// A Redis RDB snapshot (`REDIS00xx`).
    RedisRdb,
    /// A MongoDB BSON dump (`.bson`).
    Bson,
    /// An image with optional EXIF/XMP/IPTC/PNG/GIF metadata (`JPEG`, `PNG`, `WebP`, `TIFF`, `GIF`, `HEIC`, `AVIF`).
    Image,
    /// A video or audio container with metadata atoms (`MP4`, `MOV`, `M4V`, `M4A`).
    Video,
    /// A network packet capture (`.pcap`, `.pcapng`).
    Pcap,
    /// A macOS `.DS_Store` directory metadata file.
    DsStore,
}

fn is_json_object_head(extension: &str, expected_ext: &str, head: &[u8]) -> bool {
    if extension != expected_ext || head.contains(&0) {
        return false;
    }
    let body = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    let trimmed = body.iter().copied().find(|b| !b.is_ascii_whitespace());
    trimmed == Some(b'{')
}

fn format_of(path: &Path, head: &[u8]) -> Option<Format> {
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    // A BSON document length can read as a short magic such as gzip's.
    if bson::is_bson(path, head) {
        return Some(Format::Bson);
    }
    if CODE_PACKAGES.contains(&extension.as_str()) {
        if extension == "jmod" && head.starts_with(JMOD_MAGIC) {
            return Some(Format::CodePackage);
        }
        return head
            .starts_with(b"PK\x03\x04")
            .then_some(Format::CodePackage);
    }
    if head.starts_with(b"PK\x03\x04") {
        Some(Format::Zip)
    } else if head.starts_with(sevenz::MAGIC) {
        Some(Format::SevenZ)
    } else if head.starts_with(rar::RAR4_MAGIC) || head.starts_with(rar::RAR5_MAGIC) {
        Some(Format::Rar)
    } else if head.starts_with(&[0x1f, 0x8b]) {
        Some(Format::Gzip)
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(Format::Zstd)
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Some(Format::Xz)
    } else if is_bzip2(head) {
        Some(Format::Bzip2)
    } else if extension == "msg" && head.starts_with(ole::MAGIC) {
        Some(Format::OutlookMessage)
    } else if is_tar(head) {
        Some(Format::Tar)
    } else if head.starts_with(b"PAR1") || head.starts_with(b"PARE") {
        Some(Format::Parquet)
    } else if avro::is_avro(head) {
        Some(Format::Avro)
    } else if orc::is_orc(path, head) {
        Some(Format::Orc)
    } else if arrow::is_arrow(path, head) {
        Some(Format::Arrow)
    } else if is_pdf(head) {
        Some(Format::Pdf)
    } else if head.starts_with(sqlite::MAGIC) {
        Some(Format::Sqlite)
    } else if sqlite::WAL_MAGIC.iter().any(|m| head.starts_with(m)) {
        Some(Format::SqliteWal)
    } else if is_journal(path, head) {
        Some(Format::SqliteJournal)
    } else if head.starts_with(b"PGDMP") {
        Some(Format::PgDump)
    } else if redis_rdb::is_redis_rdb(head) {
        Some(Format::RedisRdb)
    } else if head.get(8..12) == Some(b"DUCK".as_slice())
        || (matches!(extension.as_str(), "db" | "sqlite" | "sqlite3" | "duckdb")
            && head.contains(&0))
    {
        Some(Format::OtherDatabase)
    } else if is_json_object_head(&extension, "ipynb", head) {
        Some(Format::Notebook)
    } else if is_json_object_head(&extension, "har", head) {
        Some(Format::Har)
    } else if tfstate::is_tfstate(path, head) {
        Some(Format::TfState)
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(b"\x89PNG\r\n\x1a\n")
        || (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP")
        || image_meta::is_tiff(head)
        || image_meta::is_gif(head)
        || image_meta::is_isobmff_image(head)
    {
        Some(Format::Image)
    } else if video_meta::is_video(path, head) {
        Some(Format::Video)
    } else if pcap::is_pcap(head) {
        Some(Format::Pcap)
    } else if ds_store::is_ds_store(head) {
        Some(Format::DsStore)
    } else if mail::is_mbox(head) || (extension == "mbox" && head.starts_with(b"From ")) {
        Some(Format::Mailbox)
    } else if extension == "eml" && !head.contains(&0) {
        Some(Format::Email)
    } else {
        None
    }
}

/// Only a header at the very start: readers accept one anywhere in the
/// first kilobyte, but then a text file that mentions it would be taken for
/// a PDF and lose its own scan.
fn is_pdf(head: &[u8]) -> bool {
    head.starts_with(b"%PDF-")
}

/// A rollback journal is named `<database>-journal`. Its header is zeroed
/// when the journal is kept after a commit (`journal_mode=PERSIST`).
fn is_journal(path: &Path, head: &[u8]) -> bool {
    let named = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with("-journal"));
    named
        && (head.starts_with(sqlite::JOURNAL_MAGIC)
            || (head.len() >= 512 && head[..28].iter().all(|&b| b == 0)))
}

/// `BZh1`..`BZh9`, then a block or the end of an empty stream.
fn is_bzip2(head: &[u8]) -> bool {
    head.len() >= 10
        && head.starts_with(b"BZh")
        && (b'1'..=b'9').contains(&head[3])
        && matches!(
            &head[4..10],
            [0x31, 0x41, 0x59, 0x26, 0x53, 0x59] | [0x17, 0x72, 0x45, 0x38, 0x50, 0x90]
        )
}

fn is_tar(head: &[u8]) -> bool {
    head.get(257..262) == Some(b"ustar".as_slice())
}

/// Whether `expand` can open a file that starts with `head` (512 bytes are enough).
pub(crate) fn is_container(path: &Path, head: &[u8]) -> bool {
    format_of(path, head).is_some()
}

/// Whether `head` (at least 512 bytes when available) is recognized as an
/// opened data-lake container (`Avro`, `Orc`, or `Arrow`).
pub fn is_datalake_container(path: &Path, head: &[u8]) -> bool {
    matches!(
        format_of(path, head),
        Some(Format::Avro | Format::Orc | Format::Arrow)
    )
}

/// Whether a container is also plain text, so that it is still scanned as such
/// when it is not opened (containers off, or over the size limit).
pub(crate) fn reads_as_text(path: &Path, head: &[u8]) -> bool {
    tfstate::is_tfstate(path, head)
}

/// Units for a whole file held in memory: the `binary.*` artifact when it
/// applies, then everything inside. Call only when `is_container` is true.
pub(crate) fn expand(path: &Path, commit_oid: Option<&str>, bytes: &[u8]) -> Vec<ScanUnit> {
    let mut walker = Walker {
        units: Vec::new(),
        commit_oid: commit_oid.map(String::from),
        top: path.to_path_buf(),
        entries_left: MAX_ENTRIES,
        bytes_left: MAX_UNPACKED_BYTES,
        exhausted: false,
        attachment_entries_left: MAX_ENTRIES,
        attachment_exhausted: false,
        in_attachment: false,
        ocr_deadline: ocr::ocr_total_budget().map(|d| std::time::Instant::now() + d),
    };
    walker.artifact(path, bytes);
    if let Some(format) = format_of(path, bytes) {
        walker.open(format, path, bytes, 1);
    }
    walker.units
}

/// Why a part of a container was not read.
type Reason = &'static str;

struct Walker {
    units: Vec<ScanUnit>,
    commit_oid: Option<String>,
    /// The file that was handed to `expand`.
    top: PathBuf,
    entries_left: usize,
    bytes_left: u64,
    /// A per-file limit was hit: nothing else is read.
    exhausted: bool,
    /// Separate entry budget for table-cell attachments (SQLite/Parquet) so
    /// attachment floods cannot starve later tables or outer archive entries.
    attachment_entries_left: usize,
    attachment_exhausted: bool,
    in_attachment: bool,
    /// Shared OCR deadline for this top-level container when configured (hook mode).
    ocr_deadline: Option<std::time::Instant>,
}

impl Walker {
    pub(super) fn for_metadata() -> Self {
        Self {
            units: Vec::new(),
            commit_oid: None,
            top: PathBuf::new(),
            entries_left: MAX_ENTRIES,
            bytes_left: MAX_UNPACKED_BYTES,
            exhausted: false,
            attachment_entries_left: MAX_ENTRIES,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
        }
    }
    fn next_ocr_timeout(&self) -> std::time::Duration {
        let per_item = ocr::ocr_timeout();
        match self.ocr_deadline {
            Some(deadline) => deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(per_item),
            None => per_item,
        }
    }

    fn location(&self, path: &Path, is_binary: bool) -> Location {
        Location {
            path: path.to_path_buf(),
            line: None,
            column: None,
            commit_oid: self.commit_oid.clone(),
            is_binary,
            container: (path != self.top).then(|| self.top.clone()),
        }
    }

    fn skip(&mut self, path: &Path, reason: Reason) {
        if self.in_attachment {
            if matches!(reason, "limit_size" | "limit_entries") {
                if self.attachment_exhausted {
                    return;
                }
                self.attachment_exhausted = true;
            }
            self.note_skipped(path, reason);
            return;
        }
        if matches!(reason, "limit_size" | "limit_entries") {
            if self.exhausted {
                return;
            }
            self.exhausted = true;
        }
        self.note_skipped(path, reason);
    }

    /// Emits a `Skipped` notice without exhausting the whole outer container walk.
    fn note_skipped(&mut self, path: &Path, reason: Reason) {
        let location = self.location(path, true);
        self.units.push(ScanUnit::Skipped {
            location,
            reason: reason.to_string(),
        });
    }

    fn artifact(&mut self, path: &Path, bytes: &[u8]) {
        let head = &bytes[..bytes.len().min(8192)];
        if let Some(kind) = detect_dangerous_binary(path, head) {
            let location = self.location(path, true);
            self.units.push(ScanUnit::BinaryArtifact {
                location,
                detected_kind: kind,
                size_bytes: bytes.len() as u64,
            });
        }
    }

    /// Counts one entry against the limit.
    fn take_entry(&mut self, container: &Path) -> bool {
        if self.in_attachment {
            if self.attachment_exhausted {
                return false;
            }
            if self.attachment_entries_left == 0 {
                self.attachment_exhausted = true;
                self.note_skipped(container, "limit_entries");
                return false;
            }
            self.attachment_entries_left -= 1;
            return true;
        }
        if self.exhausted {
            return false;
        }
        if self.entries_left == 0 {
            self.skip(container, "limit_entries");
            return false;
        }
        self.entries_left -= 1;
        true
    }

    /// Unpacks a table attachment using its own entry budget so attachment
    /// floods cannot starve later tables or outer archive entries.
    fn open_attachment(
        &mut self,
        container: &Path,
        path: PathBuf,
        data: Zeroizing<Vec<u8>>,
        depth: usize,
    ) -> bool {
        let prev = self.in_attachment;
        self.in_attachment = true;
        let ok = self.take_entry(container);
        if ok {
            self.entry(path, data, depth);
        }
        self.in_attachment = prev;
        ok
    }

    /// Reads at most what the limits allow for `packed` bytes of input.
    fn read(&mut self, reader: impl Read, packed: u64) -> Result<Zeroizing<Vec<u8>>, Reason> {
        let by_ratio = packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES);
        let allowed = by_ratio.min(self.bytes_left);
        let mut data = Zeroizing::new(Vec::new());
        reader
            .take(allowed + 1)
            .read_to_end(&mut data)
            .map_err(|_| "corrupt")?;
        if data.len() as u64 > allowed {
            return Err(if allowed == self.bytes_left {
                "limit_size"
            } else {
                "limit_ratio"
            });
        }
        self.bytes_left -= data.len() as u64;
        Ok(data)
    }

    /// Counts text made from a container against the unpacked-size limit.
    fn charge(&mut self, bytes: usize) -> Result<(), Reason> {
        self.bytes_left = self
            .bytes_left
            .checked_sub(bytes as u64)
            .ok_or("limit_size")?;
        Ok(())
    }

    /// A piece of a table: tab-separated rows starting at `line`.
    fn rows(&mut self, address: PathBuf, text: String, header: Option<&str>, line: u32) {
        let mut location = self.location(&address, false);
        location.line = (line > 1).then_some(line);
        self.units.push(ScanUnit::Text {
            location,
            content: text.into_bytes(),
            added_lines: None,
            csv_header: header.map(|h| h.as_bytes().to_vec()),
        });
    }

    /// A file found inside a container: open it again or scan it as it is.
    fn entry(&mut self, path: PathBuf, mut data: Zeroizing<Vec<u8>>, depth: usize) {
        // Compound files are opened only inside a container: on their own
        // they are old `.doc`, `.xls`, `.msi` and similar, which are not read.
        let format =
            format_of(&path, &data).or_else(|| data.starts_with(ole::MAGIC).then_some(Format::Ole));
        match format {
            Some(format) => {
                self.artifact(&path, &data);
                self.open(format, &path, &data, depth + 1);
            }
            None => {
                let mut unit = classify_plain_blob(
                    path,
                    self.commit_oid.clone(),
                    std::mem::take(&mut *data),
                    None,
                );
                match &mut unit {
                    ScanUnit::Text { location, .. }
                    | ScanUnit::GitMessage { location, .. }
                    | ScanUnit::Correlation { location, .. }
                    | ScanUnit::DiffLines { location, .. }
                    | ScanUnit::BinaryArtifact { location, .. }
                    | ScanUnit::Skipped { location, .. } => {
                        location.container = Some(self.top.clone());
                    }
                }
                self.units.push(unit);
            }
        }
    }

    fn open(&mut self, format: Format, path: &Path, bytes: &[u8], depth: usize) {
        if depth > MAX_DEPTH {
            self.skip(path, "limit_depth");
            return;
        }
        // A parser bug in one file must not stop the whole scan.
        let parsed = catch_unwind(AssertUnwindSafe(|| match format {
            Format::Zip => self.zip(path, bytes, depth, false),
            Format::CodePackage => self.zip(path, bytes, depth, true),
            Format::SevenZ => self.sevenz(path, bytes, depth),
            Format::Rar => self.rar(path, bytes, depth),
            Format::Gzip | Format::Zstd | Format::Xz | Format::Bzip2 => {
                self.compressed(format, path, bytes, depth)
            }
            Format::Tar => self.tar(path, bytes, bytes.len() as u64, false, depth),
            Format::Sqlite => self.sqlite(path, bytes, depth),
            Format::SqliteWal => self.sqlite_wal(path, bytes),
            Format::SqliteJournal => self.sqlite_journal(path, bytes),
            #[cfg(feature = "parquet")]
            Format::Parquet => self.parquet(path, bytes, depth),
            #[cfg(not(feature = "parquet"))]
            Format::Parquet => Err("unsupported"),
            Format::Avro => {
                avro::read(self, path, bytes, depth);
                Ok(())
            }
            Format::Orc => {
                orc::read(self, path, bytes, depth);
                Ok(())
            }
            Format::Arrow => {
                arrow::read(self, path, bytes, depth);
                Ok(())
            }
            #[cfg(feature = "pdf")]
            Format::Pdf => self.pdf(path, bytes, depth),
            #[cfg(not(feature = "pdf"))]
            Format::Pdf => Err("unsupported"),
            Format::Ole => self.ole(path, bytes, depth),
            Format::OtherDatabase => Err("unsupported"),
            Format::Email => self.eml(path, bytes, depth),
            Format::Mailbox => self.mbox(path, bytes, depth),
            Format::OutlookMessage => self.msg(path, bytes, depth),
            Format::Notebook => self.notebook(path, bytes),
            Format::Har => self.har(path, bytes),
            Format::TfState => {
                tfstate::read(self, path, bytes);
                Ok(())
            }
            Format::PgDump => self.pg_dump(path, bytes),
            Format::RedisRdb => {
                redis_rdb::read(self, path, bytes, depth);
                Ok(())
            }
            Format::Bson => {
                bson::read(self, path, bytes, depth);
                Ok(())
            }
            Format::Image => self.image_meta(path, bytes),
            Format::Video => self.video_meta(path, bytes),
            Format::Pcap => {
                pcap::read(self, path, bytes);
                Ok(())
            }
            Format::DsStore => {
                ds_store::read(self, path, bytes);
                Ok(())
            }
        }));
        match parsed {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => self.skip(path, reason),
            Err(_) => self.skip(path, "parser_panic"),
        }
    }

    /// One compressed file: a TAR is opened, anything else is scanned as
    /// the file without the extension (`dump.sql.xz!/dump.sql`).
    fn compressed(
        &mut self,
        format: Format,
        path: &Path,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(), Reason> {
        let packed = bytes.len() as u64;
        let (data, extensions): (_, &[&str]) = match format {
            Format::Gzip => (
                self.read(flate2::read::MultiGzDecoder::new(bytes), packed)?,
                &["gz"],
            ),
            Format::Zstd => (
                self.read(crate::image::ZstdFrames::new(bytes), packed)?,
                &["zst", "zstd"],
            ),
            Format::Xz => (
                self.read(
                    lzma_rust2::XzReader::new_mem_limit(bytes, true, XZ_MEMORY_KB),
                    packed,
                )?,
                &["xz"],
            ),
            _ => (
                self.read(bzip2::read::MultiBzDecoder::new(bytes), packed)?,
                &["bz2", "bz"],
            ),
        };
        if is_tar(&data) {
            return self.tar(path, &data, packed, true, depth);
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let inner = match name.rsplit_once('.') {
            Some((stem, extension))
                if extensions.iter().any(|e| extension.eq_ignore_ascii_case(e)) =>
            {
                stem
            }
            _ => "content",
        };
        if self.take_entry(path) {
            self.entry(join(path, inner), data, depth);
        }
        Ok(())
    }

    fn tar(
        &mut self,
        path: &Path,
        bytes: &[u8],
        packed: u64,
        already_charged: bool,
        depth: usize,
    ) -> Result<(), Reason> {
        let mut archive = tar::Archive::new(bytes);
        for item in archive.entries().map_err(|_| "corrupt")? {
            let mut item = item.map_err(|_| "corrupt")?;
            if !item.header().entry_type().is_file() {
                continue;
            }
            if !self.take_entry(path) {
                break;
            }
            let name = String::from_utf8_lossy(&item.path_bytes()).into_owned();
            if is_ignored_entry(&name) {
                continue;
            }
            let inner = join(path, &name);
            let size = item.size();
            let result = if already_charged {
                if size > bytes.len() as u64 {
                    Err("corrupt")
                } else {
                    let mut data = Zeroizing::new(Vec::with_capacity(size as usize));
                    item.read_to_end(&mut data)
                        .map_err(|_| "corrupt")
                        .map(|_| data)
                }
            } else {
                self.read(item, packed)
            };
            match result {
                Ok(data) if data.len() as u64 == size => self.entry(inner, data, depth),
                Ok(_) => self.skip(&inner, "corrupt"),
                Err(reason) => self.skip(&inner, reason),
            }
        }
        Ok(())
    }

    fn zip(
        &mut self,
        path: &Path,
        bytes: &[u8],
        depth: usize,
        is_code_package: bool,
    ) -> Result<(), Reason> {
        let bytes = if is_code_package
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("jmod"))
        {
            bytes.strip_prefix(JMOD_MAGIC).unwrap_or(bytes)
        } else {
            bytes
        };
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "corrupt")?;
        if !is_code_package && let Some(kind) = office::Kind::of(&archive) {
            self.office(kind, &mut archive, path, depth);
        } else {
            let mut code_pkg_skipped = 0usize;
            for index in 0..archive.len() {
                if is_code_package {
                    match archive.by_index_raw(index) {
                        Ok(file) if file.is_dir() => continue,
                        Ok(file) => {
                            let name = file.name().unwrap_or_default();
                            if is_code_package_binary_entry(&name) {
                                code_pkg_skipped += 1;
                                if code_pkg_skipped > MAX_CODE_PACKAGE_SKIPPED {
                                    self.skip(path, "limit_entries");
                                    break;
                                }
                                continue;
                            }
                        }
                        Err(_) => {
                            self.skip(path, "corrupt");
                            break;
                        }
                    }
                }
                if !self.take_entry(path) {
                    break;
                }
                if let Some((name, data)) =
                    self.zip_entry(&mut archive, index, path, is_code_package)
                {
                    self.entry(join(path, &name), data, depth);
                }
            }
        }
        self.zip_hidden(&mut archive, path, bytes, depth);
        Ok(())
    }

    /// Name and content of one entry, or `None` when there is nothing to scan
    /// (a directory, an ignored file, or one already reported as skipped).
    fn zip_entry(
        &mut self,
        archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
        index: usize,
        container: &Path,
        is_code_package: bool,
    ) -> Option<(String, Zeroizing<Vec<u8>>)> {
        let (name, packed, encrypted) = match archive.by_index_raw(index) {
            Ok(file) if file.is_dir() => return None,
            Ok(file) => (
                file.name().map(|n| n.to_string()).unwrap_or_default(),
                file.compressed_size(),
                file.encrypted(),
            ),
            Err(_) => {
                self.skip(container, "corrupt");
                return None;
            }
        };
        if is_ignored_entry(&name) || (is_code_package && is_code_package_binary_entry(&name)) {
            return None;
        }
        let inner = join(container, &name);
        if encrypted {
            self.skip(&inner, "encrypted");
            return None;
        }
        let read = match archive.by_index(index) {
            Ok(file) => self.read(file, packed),
            Err(zip::result::ZipError::UnsupportedArchive(_)) => Err("unsupported"),
            Err(_) => Err("corrupt"),
        };
        match read {
            Ok(data) => Some((name, data)),
            Err(reason) => {
                self.skip(&inner, reason);
                None
            }
        }
    }
}

/// Images, fonts, lock files: skipped inside archives as they are in a repository.
fn is_ignored_entry(name: &str) -> bool {
    Path::new(name)
        .file_name()
        .is_some_and(|file| is_ignored_dir_or_file(Path::new(file)))
}

fn is_code_package_binary_entry(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            CODE_PACKAGE_BINARY_EXTENSIONS
                .iter()
                .any(|b| ext.eq_ignore_ascii_case(b))
        })
}

/// `outer!/inner`. Control characters from an archive never reach a terminal.
pub(crate) fn join(container: &Path, name: &str) -> PathBuf {
    let clean: String = name
        .trim_start_matches('/')
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    PathBuf::from(format!("{}!/{clean}", container.display()))
}

/// Appends a value with line breaks and tabs turned into spaces.
fn push_line(text: &mut String, value: &str) {
    text.extend(value.chars().map(|c| match c {
        '\n' | '\r' | '\t' => ' ',
        c => c,
    }));
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_tar_is_not_double_charged() {
        let payload = vec![b'a'; 8192];
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "data.txt", Cursor::new(&payload))
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_buf).unwrap();
        let gz_bytes = gz.finish().unwrap();

        // Give enough budget for one full copy of the TAR, but less than 1.5x.
        let budget = (tar_buf.len() as u64) + 512;
        let mut walker = Walker {
            top: PathBuf::from("archive.tar.gz"),
            commit_oid: None,
            bytes_left: budget,
            entries_left: 10,
            exhausted: false,
            attachment_entries_left: 10,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
            units: Vec::new(),
        };
        walker
            .compressed(Format::Gzip, Path::new("archive.tar.gz"), &gz_bytes, 0)
            .unwrap();
        assert!(
            walker
                .units
                .iter()
                .any(|u| matches!(u, ScanUnit::Text { .. })),
            "inner file should be scanned without hitting limit_size from double-charging"
        );
        assert_eq!(walker.bytes_left, budget - tar_buf.len() as u64);
    }

    #[test]
    fn attachment_limit_size_latches_without_exhausting_outer_walker() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &[b'a'; 4096]).unwrap();
        let big_gz = gz.finish().unwrap();

        let mut walker = Walker {
            top: PathBuf::from("a.sqlite"),
            commit_oid: None,
            bytes_left: 512,
            entries_left: 10,
            exhausted: false,
            attachment_entries_left: 10,
            attachment_exhausted: false,
            in_attachment: false,
            ocr_deadline: None,
            units: Vec::new(),
        };
        assert!(walker.open_attachment(
            Path::new("a.sqlite!/t"),
            PathBuf::from("a.sqlite!/t!/row-1"),
            Zeroizing::new(big_gz.clone()),
            0,
        ));
        assert!(
            walker.attachment_exhausted,
            "limit_size inside an attachment must latch attachment_exhausted"
        );
        assert!(
            !walker.open_attachment(
                Path::new("a.sqlite!/t"),
                PathBuf::from("a.sqlite!/t!/row-2"),
                Zeroizing::new(big_gz),
                0,
            ),
            "subsequent attachments must be skipped immediately once limit_size latches"
        );
        let limit_skips = walker
            .units
            .iter()
            .filter(|u| matches!(u, ScanUnit::Skipped { reason, .. } if reason == "limit_size"))
            .count();
        assert_eq!(limit_skips, 1);
        assert!(
            !walker.exhausted,
            "attachment limit_size must not exhaust outer container walk"
        );
        assert!(walker.take_entry(Path::new("a.sqlite")));
    }

    #[test]
    fn duckdb_header_is_flagged_as_binary_and_unsupported() {
        let mut buf = [0u8; 32];
        buf[8..12].copy_from_slice(b"DUCK");
        let units = expand(Path::new("analytics.duckdb"), None, &buf);
        assert!(
            units
                .iter()
                .any(|u| matches!(u, ScanUnit::BinaryArtifact { .. }))
        );
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "unsupported"
        )));
    }
}
