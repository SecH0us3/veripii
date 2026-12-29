# Containers

[← Architecture](../ARCHITECTURE.md)

Archives, compressed files, office files, databases, PDF files and e-mail are opened in memory by `crates/veripii-sources/src/container/`. Nothing is written to disk; names from inside a file are used only as addresses, such as `report.zip!/data.xlsx!/Sheet1:12`. Every limit counts bytes actually read, so headers that lie do not help. Whatever cannot be read becomes a `Skipped` unit with a reason.

## Opening a file

```mermaid
flowchart TD
    FILE["A file from fs, stdin or a Git blob"] --> KNOWN{"extract_containers on<br/>and recognised by its first bytes?"}
    KNOWN -->|"no"| PLAIN["Scanned as text<br/>or reported as binary"]
    KNOWN -->|"yes"| BIG{"512 MB or less?"}
    BIG -->|"no"| LS["Skipped: limit_size"]
    BIG -->|"yes"| ART["binary.* finding for the file itself,<br/>when the format is a risky one"]
    ART --> FORMAT{"Format"}

    FORMAT -->|"Zip, CodePackage, SevenZ, Rar,<br/>Gzip, Zstd, Xz, Bzip2, Tar"| ARCH["Archive entries<br/>ZIP, code packages, 7z, RAR,<br/>TAR, compressed, hidden ZIP data too"]
    FORMAT -->|"Email, Mailbox, OutlookMessage"| MAIL["E-mail<br/>subject and body,<br/>attachments as entries"]
    FORMAT -->|"Zip holding OOXML<br/>or OpenDocument"| DOC["Office documents<br/>text, comments, properties,<br/>deleted and hidden text"]
    FORMAT -->|"Notebook, Har, TfState,<br/>Pcap, DsStore"| NB["Notebook / HAR / debug<br/>cell outputs, HTTP/gzip,<br/>PCAP, .DS_Store, tfstate"]
    FORMAT -->|"Sqlite, Parquet, Avro, Orc,<br/>Arrow, PgDump, RedisRdb, Bson"| TAB["Tables & dumps<br/>rows/documents with keys,<br/>deleted SQLite rows too"]
    FORMAT -->|"SqliteWal, SqliteJournal"| OLD["Old SQLite pages<br/>rows, each once"]
    FORMAT -->|"Pdf"| PDF["PDF pages and files<br/>text, EmbeddedFiles, OCR<br/>in a child process"]
    FORMAT -->|"Image"| IMG["Image metadata and OCR<br/>EXIF, IPTC, XMP, PNG/GIF,<br/>HEIC/AVIF, offline OCR"]
    FORMAT -->|"Video"| VID["Video metadata<br/>MP4/MOV udta, keys/ilst,<br/>ISO 6709 GPS, XMP"]
    FORMAT -->|"OtherDatabase"| UNS["Skipped: unsupported<br/>(encrypted DB, DuckDB)"]

    ARCH --> ENTRY["Each entry"]
    MAIL --> ENTRY
    MAIL --> TEXT
    PDF --> ENTRY
    TAB -->|"blobs and values<br/>that are files"| ENTRY
    ENTRY -.->|"another container,<br/>nesting 3 at most"| FORMAT
    ENTRY -->|"anything else"| PLAIN

    DOC --> TEXT["Text units"]
    NB --> TEXT
    TAB --> TEXT
    OLD --> TEXT
    PDF --> TEXT
    IMG --> TEXT
    VID --> TEXT

    classDef quiet stroke:#8c959f,stroke-dasharray:4 3
    classDef child stroke:#8250df,stroke-width:2px
    class LS,UNS quiet
    class PDF child
```

Office text that a reader does not see (deleted revisions, hidden runs, hidden sheets) is kept in separate units with `(deleted)` or `(hidden)` in the address (`container/office.rs`). An OLE compound file found inside a container (`Ole`, never a top-level `.doc` or `.xls`) is opened with the `cfb` crate (`container/ole.rs`): an inserted file (`\x01Ole10Native`) or a whole document (`Package`, `CONTENTS`) goes back to the entry step; other streams are skipped as `binary`.

A zstd, xz or bzip2 file is unpacked like a gzip one (`container/mod.rs`): a TAR inside is opened, anything else is one entry named without the extension (`dump.sql.xz!/dump.sql`). All four are found by their first bytes. The xz reader is given at most 256 MB for its dictionary.

E-mail is read in `container/mail.rs`: `.eml` (by its name) and mailboxes (`.mbox`, or any file that starts with a `From ` line and a header field) with the `mail-parser` crate, Outlook `.msg` files with `cfb`. The subject and the text of the body, HTML turned into text, become one unit (`order.eml!/body`, `Inbox!/message-3/body`); attachments go back to the entry step, and attached messages are read the same way, 3 deep at most. Addresses in the header and Outlook recipients are not read, so a sender's name and address are not a finding in every message.

In a ZIP file, the bytes that no listed entry or directory record covers are searched for local entry headers (older copies with the same name, unlisted entries); what is left, when it is text or another container, is read as a piece outside the entries (`container/zip_hidden.rs`). Archive and entry comments become one text unit.

Deleted SQLite rows are read back from free blocks, unused gaps and free pages of the database (`container/sqlite_pages.rs`). A row is kept only when its value types fit the table and its text is valid; values still in live rows are left out by comparing hashes, never copies. `-wal` and `-journal` files are read as sets of old pages without a schema.

PostgreSQL custom-format dumps (`PgDump`, `container/pg_dump.rs`) unpack `BLK_DATA` blocks (none, zlib, lz4, or zstd) with column headers from `COPY ... FROM stdin`. Apache Avro (`Avro`, `container/avro.rs`, `.avro`), Apache ORC (`Orc`, `container/orc.rs`, `.orc`), and Apache Arrow IPC / Feather v1–v2 (`Arrow`, `container/arrow.rs`, `.arrow`/`.arrows`/`.feather`) are extracted in pure Rust in memory without heavy external crates, emitting TSV rows with column headers (`!/rows`) and opening nested container blobs as attachments; all three are also flagged as `binary.database_backup` when detected. Redis RDB snapshots (`RedisRdb`, `container/redis_rdb.rs`) extract keys and string, list, set, sorted set and hash values, decoding LZF, listpack, ziplist, quicklist and intset; printable runs are taken only from the first record that is not decoded (streams, modules) and from commands appended after the snapshot. MongoDB BSON dumps (`Bson`, `container/bson.rs`) flatten concatenated BSON documents into `key=value` lines. In both, a stored value that is compressed or a file of its own is opened as an attachment. LevelDB/RocksDB (`.ldb`/`.sst`), Python pickle (`.pkl`/`.pickle`), and HDF5 (`.h5`/`.hdf5`) are flagged as `binary.database_backup`. Jupyter Notebooks (`Notebook`, `container/notebook.rs`) extract cell sources and outputs (`stream`, `text/plain`, `text/html`, `text/csv`, `application/json`, errors). HTTP Archives (`Har`, `container/har.rs`) extract request URLs, headers, query strings, cookies, and text bodies (including base64 and gzip+base64 payloads). Packet captures (`Pcap`, `container/pcap.rs`, `.pcap`/`.pcapng`) extract printable HTTP/JSON/text payloads from captured frames. macOS `.DS_Store` files (`DsStore`, `container/ds_store.rs`) extract UTF-16BE filenames (including already-deleted files). Java `.hprof`, Windows Minidump (`MDMP`), and ELF core dumps (`ET_CORE`) are flagged as `binary.database_backup`. Terraform state files (`TfState`, `container/tfstate.rs`, `.tfstate` / `.tfstate.backup`) are scanned as they are; outputs and per-resource attributes are also flattened onto single `key=value` lines (`file.tfstate!/resources`), as `ScanUnit::Correlation`, from which only `composite.multi_pii_line` findings are taken, so that no value is reported twice. Git diffs scan the changed lines of the file itself and do not build that view.

`SevenZ` archives (`container/sevenz.rs`) are opened in memory with `sevenz-rust2`, and `Rar` archives (RAR 1.5–4.x and RAR 5, `container/rar.rs`) with `rar-reader`; encrypted archives/entries are reported as `encrypted`.

JPEG, PNG, WebP, TIFF, GIF, HEIC/HEIF, and AVIF images (`Image`, `container/image_meta.rs`) are scanned for EXIF, IPTC (`APP13` and TIFF tag), XMP, GIF extensions, ISO BMFF `iinf`/`iloc` items, and PNG text chunks (`COM`, `tEXt`, `zTXt`, `iTXt`, `eXIf`). When offline OCR is enabled (default; disable with `--no-ocr` or `scan.ocr = false`), `container/ocr.rs` also runs `tesseract` or the macOS Apple Vision helper via stdin/stdout without writing image bytes to disk. MP4, MOV, M4V, and M4A containers (`Video`, `container/video_meta.rs`) are scanned for `moov/udta`, QuickTime `keys`/`ilst`, ISO 6709 GPS coordinates, and XMP `uuid` boxes without reading `mdat` media frames. DuckDB files (`DUCK` magic or `.duckdb`) are flagged as `OtherDatabase` (`unsupported`).

A parser panic inside one file is caught (`catch_unwind`) and reported as `parser_panic`; the scan goes on. Code packages (`CodePackage`: `.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.ipa`, `.whl`, `.egg`, `.nupkg`, `.vsix`, `.xpi`, `.jmod`) are opened as ZIP archives, silently skipping compiled bytecode, native binaries and font assets (`.class`, `.dex`, `.so`, `.dylib`, `.dll`, `.pyc`, `.pyo`, `.o`, `.a`, `.wasm`, `.ttf`, `.otf`, `.woff`, `.woff2`) instead of emitting `Skipped("binary")` while still scanning configs, scripts and nested containers.

## Limits

| Limit | Value | Reason when hit |
| :--- | :--- | :--- |
| Nesting | 3 containers deep | `limit_depth` |
| Entries | 10,000 per top-level file (plus a separate 10,000-entry budget for SQLite/Parquet cell attachments) | `limit_entries` |
| Unpacked bytes, text from rows and pages included | 512 MB per top-level file | `limit_size` |
| Compression ratio | 100:1, always allowed up to 10 MB | `limit_ratio` |
| File read into memory | 512 MB | `limit_size` |
| Parquet footer | 64 MB | `limit_size` |
| Schema nesting (Parquet, Avro, ORC, Arrow) | 64 levels | `unsupported` |
| Avro metadata | 1,024 entries / 16 MB | `limit_entries`, `limit_size` |
| ORC compression block / footer | 16 MB / 64 MB | `limit_size` |
| Arrow metadata / footer | 64 MB | `limit_size` |
| Data-lake columns (Avro, ORC, Arrow) | 10,000 | `unsupported` |
| PDF reading time | 30 seconds per file | `limit_time` |
| PDF reader memory (Linux) | 2 GB plus the file size | `parser_crash` |
| OCR per image / scanned PDF page | 30 seconds, 32 MB input, max 20 scanned pages per PDF | `limit_time`, `limit_size` |

Other reasons: `encrypted`, `corrupt`, `unsupported`, `parser_panic`, `binary` (a value or entry that is not text), `ocr_unavailable` (OCR enabled with no local OCR backend available), `deleted_rows` (text of large deleted SQLite rows in overflow pages), `old_versions` (earlier versions of a PDF file not read: out of time, over the size limit or a reader failure after the current version was sent), `no_text` (PDF pages with pictures only when OCR produces no text).

## Container images

`veripii scan image --input` reads an image saved to a file (`ImageSource`, `crates/veripii-sources/src/image.rs`): a `docker save` or `podman save` archive, or an OCI image layout as a tar or a folder. In the default binary a registry reference is refused with exit code `2`; the `veripii-net` build downloads it first (see [Images from a registry](#images-from-a-registry)).

```mermaid
flowchart TD
    FILE["Image file or folder"] --> LIST["1 List the entries<br/>offsets of each blob"]
    LIST --> MANIFEST["index.json or manifest.json<br/>manifest, settings, layer order<br/>one platform (--platform)"]
    MANIFEST --> SETTINGS["Settings as text<br/>config (env), (labels),<br/>(entrypoint), (history)"]
    MANIFEST --> DIGEST["2 Check each layer's sha256<br/>mismatch: Skipped corrupt"]
    DIGEST --> HEADERS["3 Read the layers' file lists<br/>whiteouts .wh.name and .wh..wh..opq"]
    HEADERS --> FATE["Mark each file: kept,<br/>(deleted) or (replaced) by a later layer"]
    FATE --> BASE{"Layer in --base-image?"}
    BASE -- yes --> SKIPBASE["Not read<br/>counted in summary base_image"]
    BASE -- no --> FILES["4 Read the files one at a time<br/>text, or opened as a container"]
    SETTINGS --> ENGINE["ScanEngine"]
    FILES --> ENGINE
```

- The archive is never loaded whole: each blob is read from its offset, the layers are read three times (digest, file list, files) and a thread hands units to the engine through a queue of 32.
- Layers are gzip, zstd (`ruzstd`, pure Rust) or plain tar, told apart by their first bytes.
- A layer is from the base when its `diff_id` is the `diff_id` of a layer of any `--base-image`, for any of its platforms. With `--base-image`, the summary gets `base_image` (layers of the image, layers left out) through `Source::summarize`; when no layer matched, a warning goes to stderr before the scan.
- Addresses: `app.tar!/<12 characters of the layer digest>/etc/app.conf`, with ` (deleted)` or ` (replaced)` when a later layer removes or overwrites the file. Files inside a document or archive go on as usual: `…/report.docx!/word/document.xml`.
- A file over 10 MB is `limit_size`; a binary file is `binary` after reading its first 8 KB. Symbolic links, devices and whiteout markers are not read. At most 1,000,000 files per image (`limit_entries`).
- Layers of `--base-image` are neither checked nor read, so they may be missing from the image folder.
- Archives and databases inside an image are opened, but the `binary.*` rules, which flag such files in a repository, do not apply.
- Names and email addresses in the folders of installed software (`share/doc`, `share/licenses`, `share/man`, `usr/include`, `lib/gcc`, package databases of apk, dpkg, rpm and pacman, Python `.dist-info` and `.egg-info`) and code-package manifest metadata (`META-INF/MANIFEST.MF`, `META-INF/*.SF`, `META-INF/*.RSA`, `META-INF/*.DSA`, `META-INF/*.EC`, `META-INF/maven/**`, `*.nuspec`) are not reported. The rule applies to any path inside an archive or image (`builtin_system_file`); cards, documents and secrets are still found there.

## Images from a registry

`veripii-net scan image <reference>` (`crates/veripii-net/`, the `veripii-net` build only) downloads the image, then hands the folder to `ImageSource` with the reference as the name in addresses: `ghcr.io/org/app@sha256:…!/<layer>/<path>`. This is the only network boundary in `veripii`.

```mermaid
sequenceDiagram
    participant N as NetImageSource
    participant R as Registry
    participant T as Token service
    participant C as Blob host (CDN)
    participant I as ImageSource

    N->>R: GET /v2/repo/manifests/tag
    R-->>N: 401 WWW-Authenticate Bearer realm, service
    N->>T: GET realm with scope repository:repo:pull<br/>Basic login if one is configured, HTTPS only
    T-->>N: token, kept in wiped memory
    N->>R: manifests with the token: index, then one platform
    N->>R: settings and layers with the token
    R-->>N: 307 to another host
    N->>C: GET without the token
    C-->>N: blob, size and sha256 checked while written
    Note over N: temporary OCI layout,<br/>layers of --base-image not downloaded
    N->>I: the folder, named reference@sha256
    I-->>N: scan units as for --input
    Note over N: folder removed when the scan ends
```

- References follow Docker's rules: `alpine` is `docker.io/library/alpine:latest`, reached at `registry-1.docker.io`. Only `sha256` digests are read; a reference with a digest must match the manifest.
- HTTPS with rustls (`ring`) and built-in Mozilla roots; plain HTTP only for a registry on `localhost` or `127.0.0.0/8`, which also skips the proxy. `HTTPS_PROXY` and `NO_PROXY` apply otherwise.
- Redirects are followed by `veripii-net` (at most 5): the `Authorization` header goes only to the registry's own origin and never again once a redirect left it; HTTPS to HTTP is refused. The token service must be HTTPS too.
- Credentials (`crates/veripii-net/src/auth.rs`): docker `config.json` (`auths`, then `credHelpers` or `credsStore`, run as `docker-credential-<name> get`), `GITHUB_TOKEN` for `ghcr.io`, `CI_REGISTRY_USER` and `CI_REGISTRY_PASSWORD` or `CI_JOB_TOKEN` for `CI_REGISTRY`. Never from arguments. Messages name the source, never the value.
- A token that runs out during a long download is asked for again, once per request.

| Limit | Value |
| :--- | :--- |
| Manifest or index | 4 MB |
| Image settings | 16 MB |
| Token answer, `config.json`, credential helper answer | 1 MB |
| Layers per image | 1,000 |
| Platforms read from an index | 256 |
| Layers downloaded per image, all together | 16 GB |
| Connect, first byte, each read | 30 s, 120 s, 120 s |

## The PDF child process

A PDF page is a small program: forms can draw other forms, streams can unpack to gigabytes, and the PDF library cannot be stopped from outside. So the binary starts itself again for each PDF file and reads it there. A hang or a crash costs only that file.

```mermaid
sequenceDiagram
    participant W as Walker (scanner process)
    participant C as veripii __pdf-worker (child)

    W->>C: start with stdin and stdout piped, stderr closed
    W->>C: stdin: byte budget (u64), then the PDF
    Note over C: Linux: memory limit set first (rlimit)
    C->>W: magic line "veripii-pdf-1"
    loop each page
        C->>W: frame M (properties), P (page text),<br/>H (covered text), I (page PNG) or S (skipped)
    end
    C->>W: frame A (embedded files), then V (current done)
    loop each earlier version, newest first, at most 16
        C->>W: frame D (lines not in the current version)
    end
    C->>W: frame E (end, with a reason or empty)
    Note over W: frame lengths checked against the byte budget,<br/>text kept in buffers wiped after use
    alt no end frame within 30 seconds, after frame V
        W->>C: kill
        Note over W: Skipped: (old versions) old_versions
    else no end frame within 30 seconds
        W->>C: kill
        Note over W: Skipped: limit_time
    else child dies without an end frame
        Note over W: Skipped: parser_crash
    end
```

Each frame is a tag byte, a little-endian `u32` length and the payload. Nothing from the child is trusted: unknown tags make the file `corrupt`, unknown reasons become `corrupt`, and a reply over the budget becomes `limit_size`. Tests use the test binary itself as the child (`tests/pdf.rs`, `tests/pdf_hidden.rs`).

Earlier versions: every `%%EOF` that has more bytes after it ends an earlier version of the file. The child opens each such prefix as a PDF and sends the lines that neither the current version nor a newer earlier version had; they become `page-N (deleted)` and `metadata (deleted)`. Covered text: the text device records the box of each character and every opaque dark filled shape drawn after it, outside see-through groups. A word whose characters are all inside such a shape goes to `page-N (hidden)`, and spaces take its place in `page-N`.
