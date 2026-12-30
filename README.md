# veripii

Autonomous, 100% offline **PII/PCI scanner** for Git repositories, filesystems, and CI/CD pipelines, built in Rust.

`veripii` catches accidental leaks of personal and payment data before they ship — including **payment cards, magnetic-stripe tracks, CVVs, PINs, and IBANs**; **crypto wallets, BIP-39 seed phrases, private keys, and OS recovery keys (FileVault, BitLocker)**; **passports (MRZ), driver licences, and national IDs** (US SSN/ITIN/NPI/MBI, EU Steuer-IdNr/NIR/BSN/DNI/Codice Fiscale/VAT, UK NINO/DVLA/UTR, RU/CIS SNILS/INN/IIN, BR CPF/CNS/CNPJ, and more); **emails, phone numbers, dates of birth, physical addresses, and GDPR Art. 9 health data**; **VINs, IMEIs, IMSIs, and GPS coordinates**; and **unredacted CSV/SQLite/database dumps** — using native checksum validation so you get high signal without noisy false positives.

**Website:** <https://veripii.secmy.app/> (what it is for, console usage, downloads).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/terminal.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/terminal-light.png">
  <img alt="veripii CLI scan and PII heatmap output" src="site/img/terminal.png" width="800">
</picture>

## Quick Start

1. **Install** (macOS / Linux via Homebrew — or see [Package Managers](#package-managers), [Desktop App](#desktop-app), [Prebuilt Binaries](#prebuilt-binaries-github-releases), or [Docker](#docker-github-container-registry)):

   ```bash
   brew tap SecH0us3/veripii https://github.com/SecH0us3/veripii
   brew trust --formula sech0us3/veripii/veripii
   brew install SecH0us3/veripii/veripii
   ```

2. **First scan** (all built-in rules, or a compliance/strictness preset):

   ```bash
   # Scan current directory with all built-in rules
   veripii scan fs .

   # Or pick a compliance / strictness preset (pci-dss, gdpr, hipaa, strict)
   veripii --preset gdpr scan fs .
   ```

3. **Configure & resolve findings interactively:**

   In a local terminal, `veripii scan` automatically opens the **Interactive explorer** when findings remain (`Enter` for file details with a masked Context Preview, `r`/`p` to redact or pseudonymize after a live diff, `v` to show or hide raw values, `o` to open safely, `b`/`a`/`-`/`d` to baseline, allow everywhere, exclude, or delete, `t` to toggle dark/light theme):

   ```bash
   # Generate a starter veripii.toml for your project
   veripii config init --preset gdpr

   # Or walk through findings sequentially: [b]aseline, [i]gnore, [a]llow, or [r]edact
   veripii triage .
   ```

4. **Clean, guard and prove it:**

   ```bash
   # Replace values with consistent pseudonyms, or black them out in an image
   veripii redact --mode pseudonymize export.csv -o export.pseudonymized.csv
   veripii redact-image screenshot.png --out screenshot.redacted.png

   # Check the clipboard before pasting, or watch a folder for new files
   veripii clip
   veripii watch ~/Downloads

   # Find who committed a leak, and write compliance evidence to sign
   veripii scan git --all-history --blame
   veripii audit --attest --preset pci-dss --out-dir ./audit-evidence
   ```

### Choose Your Workflow

| Goal | Where to go |
| :--- | :--- |
| Local files, Git history & interactive review | [Usage Examples](#usage-examples), [Interactive explorer](#interactive-explorer), [Interactive triage](#interactive-triage) |
| Redact or pseudonymize text and images (`redact --mode pseudonymize`, `redact-image`) | [Redacting Text & Files](#redacting-text--files), [Destructive Image Redaction](#destructive-image-redaction-veripii-redact-image) |
| Clipboard and downloads (`clip`, `watch`) | [Clipboard Guard](#clipboard-guard-veripii-clip), [Folder Watch](#folder-watch-veripii-watch) |
| Leak attribution & compliance evidence (`scan git --blame`, `audit --attest`) | [Usage Examples](#usage-examples) |
| CI/CD pipelines (GitHub Actions, GitLab CI) | [GitHub Action](#github-action), [Documentation & Integrations](#documentation--integrations) |
| Git hooks (`pre-push`, `pre-receive`, `pre-commit`) | [Git Hooks](#git-hooks-pre-push-and-pre-receive) |
| AI coding agents & MCP | [AI Agents (Claude Code, Codex, Cursor)](#ai-agents-claude-code-codex-cursor), [MCP Server](#mcp-server) |
| Container images | [Container Images](#container-images) |
| Desktop GUI | [Desktop App](#desktop-app) |
| Archives, Office, PDF+OCR & databases | [Archives, Office Files and Databases](#archives-office-files-and-databases) |
| Rules, presets & `veripii.toml` | [Detected Data Types & Rules](#detected-data-types--rules), [Configuration & Inline Suppressions](#configuration-veripiitoml--inline-suppressions-veripiiallow) |

## Key Capabilities

* **Zero-Leak by Construction (with Explicit Scope):** raw PII/PCI values are wrapped in `SensitiveText` (zeroized on drop, never serialized or logged). `ScanUnit::Text` file/diff buffers and Base64-decoded buffers are also zeroized on drop. Output only contains file, line, rule ID, length, and a **keyed BLAKE3** fingerprint (using an ephemeral random key per run by default; set `VERIPII_FINGERPRINT_KEY` for stable cross-run fingerprints; `--unsafe-unredacted` is strictly opt-in). In `sarif`, `github`, `gitlab-codequality`, step summaries, and PR comments, raw values, lengths, and short fingerprints are never emitted even when `--unsafe-unredacted` is set.
  * **Limitations:** OS pipe/subprocess (`git`) buffers, regex/formatter temporaries, and buffers inside the decompression libraries cannot be guaranteed to be erased. As in all existing formats, PII embedded inside filenames themselves is not redacted, though control characters and format markup (workflow commands, Markdown, HTML) are escaped.
* **Multi-Stage Funnel:**
  1. **Sources (`SourceRegistry`):** auto-detection order is `ci` (GitHub Actions / GitLab CI) → `stdin` pipe → `fs` (inside CI, pass explicit `veripii scan -` or `veripii scan stdin` when piping); Unix `stdin` pipe (`cat file | veripii`), filesystem (`.gitignore`-aware + dangerous binary magic-bytes detection for `.sqlite`, `.db`, `.dump`, `.bak`, `.xlsx`, `.parquet`), Git diff (`--mode commits` per-commit by default like Gitleaks/Betterleaks, plus `net-diff` and `staged`), Git full history (`--all-history` with blob OID deduplication), auto-detected CI PR/MR (`scan ci` for GitHub Actions / GitLab CI), and container images saved to a file (`scan image --input`: every layer, deleted files, image settings) or, in the separate `veripii-net` build, pulled from a registry (`scan image ghcr.io/org/app:1.2`).
  2. **Fast Pre-filter:** SIMD `aho-corasick` + linear-time `regex` (no ReDoS).
  3. **Native Checksums & Synthetic Allowlists:** Visa/MC/Amex/Discover/UnionPay/Mir/JCB/Diners (Luhn), CVV (context-required), IBAN (ISO 7064 mod 97), US ABA routing (3-7-1), US SSN/ITIN, DE Steuer-IdNr & RVNR, FR NIR (incl. `2A`/`2B`), UK NINO, ES DNI/NIE, IT Codice Fiscale, PL PESEL, NL BSN, SE Personnummer, AU TFN/Medicare, IN PAN/Aadhaar, SG NRIC/FIN, JP My Number, Email, E.164 phones, custom `veripii.toml` `checksum` templates (`luhn`, `mod11`, `mod97`, `verhoeff`), and inline `veripii:allow [rule_id]`.
  4. **Optional Offline AI Verifier (`--ai` / `--ai-model` / `--no-ai`):** Pass 2 verifier over `UNCERTAIN` findings, supporting a local pure-Rust ONNX NER model bundle (`--ai-model <PATH>`, `VERIPII_AI_MODEL`, `scan.ai_model` in `veripii.toml`) as well as the built-in deterministic heuristic scorer (`EmbeddedDecisionVerifier`), with prompt-injection sanitization, path+context-hash cache, call budget, and fail-closed error handling when an explicit ONNX model cannot be loaded. `HARD_BLOCK` findings can never be downgraded. `veripii models pack` is experimental and appends a verified trailer without changing the runtime heuristic scorer.
* **Live Progress (`stderr`):** single-screen colored dashboard in interactive TTYs; throttled line-by-line progress with `NO_COLOR` by default in CI/non-TTY (`--color auto|always|never`).

## Installation

### Package Managers

**Homebrew** (macOS on Apple Silicon, Linux x86_64 and arm64):

```bash
brew tap SecH0us3/veripii https://github.com/SecH0us3/veripii
brew trust --formula sech0us3/veripii/veripii
brew install SecH0us3/veripii/veripii
```

Homebrew loads formulae from third-party taps only after you trust them. `brew trust --formula` trusts only `veripii`, not the whole tap.

**Scoop** (Windows x86_64):

```powershell
scoop bucket add veripii https://github.com/SecH0us3/veripii
scoop install veripii/veripii
```

**mise** (macOS, Linux, Windows):

```bash
mise use --global github:SecH0us3/veripii
```

Intel Macs and Windows on ARM are not supported. Homebrew and Scoop check the SHA-256 of the archive. The hashes in [`Formula/veripii.rb`](Formula/veripii.rb) and [`bucket/veripii.json`](bucket/veripii.json) come from the Cosign-verified `SHA256SUMS.txt` (see [`scripts/update-package-manifests.sh`](scripts/update-package-manifests.sh)). mise does not check the Cosign signature; to verify it yourself, use [the Cosign verification steps below](#prebuilt-binaries-github-releases). Homebrew and Scoop clone this whole repository when you add the tap or bucket.

### Desktop App

An optional window over the same scanner, with the scanner included: [macOS (Apple Silicon)](https://github.com/SecH0us3/veripii/releases/latest/download/veripii-desktop-macos-arm64.dmg), [Windows x64](https://github.com/SecH0us3/veripii/releases/latest/download/veripii-desktop-windows-x64-setup.exe), [Debian/Ubuntu x64](https://github.com/SecH0us3/veripii/releases/latest/download/veripii-desktop-linux-x64.deb). It shows found values unredacted, and the installers have no paid publisher certificate, so the system warns on first start. See [`desktop/README.md`](desktop/README.md) for that and for signature checks.

### Prebuilt Binaries (GitHub Releases)

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/SecH0us3/veripii/releases):

* **Linux (glibc):** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (`.tar.gz`)
* **Linux (static musl / Alpine, available in `v0.2.0+`):** `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (`.tar.gz`)
* **macOS:** `aarch64-apple-darwin` (Apple Silicon) (`.tar.gz`)
* **Windows:** `x86_64-pc-windows-msvc` (`.zip`). Windows on ARM is not supported.
* **`veripii-net`** (from `v0.5.0`): `veripii-net-<version>-<target>` archives for the same targets hold the `veripii-net` binary, which can also download container images from a registry ([Container Images](#from-a-registry-veripii-net-build)). The `veripii` binary has no network code.

Each archive holds the binary, `LICENSE`, `README.md` and, from `v0.8.0` on, `THIRD-PARTY-LICENSES.txt`: the licence texts of the Rust crates built into `veripii` and `veripii-net` (Apache-2.0, MIT, BSD, ISC and other permissive licences, no copyleft). The Docker image keeps both licence files in `/usr/share/doc/veripii/`, the Claude Desktop extension (`.mcpb`) next to `LICENSE`. The file is made for each release by `scripts/third-party-licenses.sh` with [`cargo-about`](https://github.com/EmbarkStudios/cargo-about).

<details>
<summary>Verify release signature and SHA-256 checksum (Cosign)</summary>

Verify the Cosign keyless OIDC signature on `SHA256SUMS.txt` first (pinning the exact workflow and release tag), then verify the archive's SHA-256 checksum:

```bash
VERSION="v0.22.2"
ARCHIVE="veripii-${VERSION}-x86_64-unknown-linux-musl.tar.gz"

cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/SecH0us3/veripii/.github/workflows/release.yml@refs/tags/${VERSION}" \
  SHA256SUMS.txt

EXPECTED_SHA="$(awk -v f="${ARCHIVE}" 'NF >= 2 && $2 == f { print $1; exit }' SHA256SUMS.txt)"
test -n "${EXPECTED_SHA}"
echo "${EXPECTED_SHA}  ${ARCHIVE}" | sha256sum -c -
```

</details>

### GitHub Action

The composite GitHub Action downloads the release for the runner's OS/architecture, verifies the Cosign signature and `SHA256SUMS.txt` checksum before running, and does not execute arbitrary `veripii` binaries from `PATH`.

| Input | Default | Description |
| :--- | :--- | :--- |
| `version` | `v0.22.2` | Release tag to download and verify |
| `ai` | `false` | Enable built-in offline heuristic verifier (`--ai`); ignored when `ai-model` is set |
| `ai-model` | empty | Path to local ONNX NER model bundle directory or `.tar`/`.tar.gz` archive (`--ai-model`, implies `--ai`) |
| `format` | `human` | Output format (`human`, `jsonl`, `json`, `sarif`, `markdown`, `html`, `github`, `gitlab-codequality`; `github` and `gitlab-codequality` require a supporting release) |
| `preset` | empty | Named compliance/strictness scan preset (`pci-dss`, `gdpr`, `hipaa`, `strict`; cannot be combined with `only`) |
| `only` | empty | Comma-separated list of analyzers to run (categories, rule IDs, region groups, or short aliases; cannot be combined with `preset`) |
| `exclude` | empty | Comma-separated list of analyzers to exclude (categories, rule IDs, region groups, or short aliases) |
| `baseline` | empty | Path to a baseline JSON file to suppress known findings (`--baseline`) |
| `config` | empty | Path to TOML config file (`--config`). Enable AI with `ai: true` or `ai-model`. With the default `ai: false` and no model, the Action passes `--no-ai`, overriding `ai_enabled = true` in the file. |
| `warn-exit-code` | `false` | Return exit code `3` when `WARN` findings are present |
| `fail-on-skipped` | `false` | Return exit code `2` if any files were skipped (`--fail-on-skipped`). `findings`, SARIF, and the PR comment are kept when skipped files alone cause exit code `2`. |
| `upload-sarif` | `false` | Upload SARIF report to GitHub Code Scanning (requires `format: sarif` and `security-events: write`) |
| `sarif-file` | `veripii.sarif` | Path to write SARIF output when `format: sarif` |
| `comment-pr` | `false` | Post or update a single zero-leak PR summary comment (requires `pull-requests: write` and a supporting release; never use `pull_request_target`) |
| `github-token` | `${{ github.token }}` | GitHub token used when `comment-pr` is `true` |
| `image` | empty | Container image saved to a file (`docker save`, `podman save`) or an OCI image layout, relative to the workspace. When set, the Action runs `scan image --input` instead of `scan ci` (needs `v0.5.0` or newer) |
| `base-image` | empty | Saved base image whose layers are not scanned, one path per line (only with `image`) |
| `platform` | empty | Platform of a multi-platform image, as `os/arch[/variant]` (only with `image`; default: the first) |

| Output | Description |
| :--- | :--- |
| `exit-code` | Exit code returned by `veripii` (`2` if report writing or capability check fails) |
| `findings` | Active findings count (`hard_block + block + warn`), or empty if unavailable |
| `report-path` | Path to generated SARIF report when `format: sarif` and file creation succeeded, otherwise empty |

> **Security & Fork PR Notes for `format: github` and `comment-pr`:**
> - **Never use `pull_request_target`** when scanning PR code. Use `pull_request`.
> - Grant `pull-requests: write` on the job when `comment-pr: "true"`. On PRs from forks, GitHub supplies a read-only `GITHUB_TOKEN`: posting the comment emits a `::warning::` without failing the job or altering `exit-code`, while inline annotations and `GITHUB_STEP_SUMMARY` continue to work normally.
> - Requesting `format: github`, `format: gitlab-codequality`, or `comment-pr: "true"` against a release without them (`v0.2.0` and older) fails explicitly with exit code `2`.

Example with GitHub annotations, job summary, and PR comment (requires a release supporting `--format github` and `--report`; pin the action to a full 40-character commit SHA in production):

```yaml
on:
  pull_request:

permissions:
  contents: read

jobs:
  pii-scan:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      pull-requests: write # required only when comment-pr is true
    steps:
      - uses: actions/checkout@<40-char-sha>
        with:
          fetch-depth: 0
      - uses: SecH0us3/veripii@<40-char-sha>
        with:
          version: <release-with-stage-3>
          format: github
          comment-pr: "true"
```

Example with SARIF upload (pin the action to a full 40-character commit SHA in production):

```yaml
permissions:
  contents: read

jobs:
  pii-scan:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write # required only when upload-sarif is true
    steps:
      - uses: actions/checkout@<40-char-sha>
        with:
          fetch-depth: 0
      - uses: SecH0us3/veripii@<40-char-sha>
        with:
          version: v0.22.2
          format: sarif
          upload-sarif: "true"
          sarif-file: veripii.sarif
```

Example with a compliance preset and `fail-on-skipped` (pin the action to a full 40-character commit SHA in production):

```yaml
permissions:
  contents: read

jobs:
  gdpr-scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<40-char-sha>
        with:
          fetch-depth: 0
      - uses: SecH0us3/veripii@<40-char-sha>
        with:
          version: v0.22.2
          preset: gdpr
          fail-on-skipped: "true"
```

Example that scans the image a workflow builds (see [Container Images](#container-images); the image is saved to a file, so the scan needs no registry access or credentials):

```yaml
permissions:
  contents: read

jobs:
  image-scan:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write # required only when upload-sarif is true
    steps:
      - uses: actions/checkout@<40-char-sha>
      - name: Build and save the image
        run: |
          docker build -t app:ci .
          docker save -o image.tar app:ci
      - uses: SecH0us3/veripii@<40-char-sha>
        with:
          version: <release-with-scan-image>
          image: image.tar
          # base-image: base.tar   # e.g. docker save -o base.tar <the FROM image>
          # platform: linux/arm64  # for an image built for several platforms
          format: sarif
          upload-sarif: "true"
```

`format: github` and `comment-pr` work with `image` as well; findings point into the image file (`image.tar!/<layer>/app/customers.csv`). A missing `image` or `base-image` file, `base-image` or `platform` without `image`, or a release without `scan image` stop the step with exit code `2`.

### Docker (GitHub Container Registry)

Multi-arch (`linux/amd64`, `linux/arm64`) distroless images are published to GHCR:

```bash
docker run --rm -v "$PWD:/work" -w /work ghcr.io/sech0us3/veripii:latest scan fs .
```

> **Note:** The distroless image contains only the static `veripii` binary (no `git`, no `/bin/sh`). Use it for `scan fs` and `stdin` piping. For `scan git` or `scan ci` in containers, run the release binary in an image that provides `git` and a shell (see [templates/gitlab/veripii.gitlab-ci.yml](templates/gitlab/veripii.gitlab-ci.yml)).

## Usage Examples

```bash
# 1. Unix pipe (auto-detects stdin)
cat export.csv | veripii --format sarif > report.sarif
cat payload.txt | veripii --decode-base64 --format jsonl

# 2. Local directory / file scan
veripii scan fs ./crates

# 3. Git PR/MR per-commit scan (default) or full history with leak attribution (--blame)
veripii scan git --base origin/main --head HEAD --blame
veripii scan git --all-history --blame

# 3b. Compliance audit & deterministic zero-leak attestation bundle (PCI-DSS, GDPR, HIPAA, Strict)
#     Set VERIPII_FINGERPRINT_KEY to include deterministic finding fingerprints in statement;
#     integrity.statement_sha256 is computed over the compact JSON of `statement` in original key order.
#     Refuses --unsafe-unredacted, shallow clones (--git-history), and 0 active compliance text rules;
#     excludes only exact generated output files inside the target and records all scope/exclusions in JSON & Markdown.
veripii audit --attest --preset pci-dss --out-dir ./audit-evidence
# From outside the project, name its config (see "Configs Used by `veripii audit` and `--blame`"):
veripii --config project/veripii.toml audit project --attest --preset pci-dss
# Sign the attestation with Cosign (3.x bundle) or SSH:
cosign sign-blob --bundle audit-evidence/attestation.json.cosign.bundle audit-evidence/attestation.json
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n veripii-attestation audit-evidence/attestation.json

# 3a. Container image saved to a file: every layer and the image settings
docker save -o app.tar ghcr.io/org/app:1.2
veripii scan image --input app.tar
# ... or downloaded from the registry by the veripii-net build
veripii-net scan image ghcr.io/org/app:1.2

# 4. Auto-detect GitHub Actions / GitLab CI PR/MR range with AI verification
veripii --ai scan ci --format sarif > veripii.sarif

# 5. Validate veripii.toml and run built-in + custom rule self-tests
veripii --config veripii.toml config check

# 6. Inspect AI verifier metadata, verify checksums, or pack external payloads (experimental)
#    Model priority: --ai-model > VERIPII_AI_MODEL > scan.ai_model (veripii.toml) > builtin heuristic
#    (--ai-model implies --ai; VERIPII_AI_MODEL and builtin heuristic require --ai or scan.ai_enabled = true)
veripii models info
veripii models verify --file weights.onnx --sha256 <HEX>
veripii models pack --binary target/release/veripii --weights weights.onnx --output veripii-airgapped
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/audit-blame.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/audit-blame-light.png">
  <img alt="veripii Git leak attribution and a compliance attestation with its SHA-256 and signing commands" src="site/img/audit-blame.png" width="800">
</picture>

## Archives, Office Files and Databases

`veripii` opens these files in memory and scans what is inside, in `fs`, `stdin` and every Git mode (a binary file in a commit is read as a whole):

| Format | What is scanned | Line number |
| :--- | :--- | :--- |
| ZIP, 7z, RAR, TAR, GZ (`.tar.gz`) | every file inside, nested archives too; in ZIP also older copies, unlisted entries, bytes outside the entries and comments | line of the inner file |
| zstd, xz, bzip2 (`.zst`, `.xz`, `.bz2`, `.tar.zst`, `.txz`, `.tbz2`) | the file inside, or every file of the TAR inside | line of the inner file |
| Code packages (`.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.ipa`, `.whl`, `.egg`, `.nupkg`, `.vsix`, `.xpi`, `.jmod`) | configs, `.env`, `.properties`, scripts, metadata and nested containers; compiled bytecode, native binaries and font assets (`.class`, `.dex`, `.so`, `.dylib`, `.dll`, `.pyc`, `.pyo`, `.o`, `.a`, `.wasm`, `.ttf`, `.otf`, `.woff`, `.woff2`) are silently skipped | line of the inner file |
| E-mail: `.eml`, mailboxes (`.mbox`, Thunderbird `Inbox`), Outlook `.msg` | subject and body text (HTML turned into text), attachments (archives and documents opened in turn), attached messages; not the addresses in the header | line in the subject and body, or in the attachment |
| XLSX | cells of every sheet (hidden ones too), shared strings, comments, pivot caches, defined names, external link caches, properties | spreadsheet row |
| ODS | cells of every sheet, cell comments, properties | spreadsheet row |
| DOCX, PPTX, ODT, ODP | text (deleted revisions and hidden text too), comments, form fields, alternative text of pictures, properties, external links, embedded media | paragraph or table row |
| Embedded objects (`oleObject1.bin` in DOCX, XLSX, PPTX) | the file inserted as an object, or the whole document inside it | line of the inner file |
| SQLite | rows of every table (also `WITHOUT ROWID`), text blobs, archives stored in blobs, the schema, deleted rows still in the file | 1 for the column names, then one per row |
| SQLite `-wal`, `-journal` | rows in the old and recent page versions these files keep | one per row |
| Packet captures (`.pcap`, `.pcapng`) | the text in each packet (HTTP requests, JSON, form bodies); each packet is read on its own, so a value split between two is missed; encrypted traffic is not read, and compressed HTTP bodies are reported as `unsupported` | one per line of text |
| `.DS_Store` | the file names it keeps, deleted files too | one per name |
| HAR (`.har`) | URLs, headers, query strings, cookies and bodies, also base64 and gzip+base64 text | line in the entry |
| Redis RDB (`.rdb`) | keys and values of strings, lists, sets, sorted sets and hashes, compact encodings too; from a stream or module value on, printable text only (reported as `unsupported`) | one per key |
| MongoDB BSON (`.bson`) | every document as `field=value`, nested names and dates included | one per document |
| Terraform state (`.tfstate`, `.tfstate.backup`) | the file as it is, plus each resource and output joined onto one line to find fields that belong together (not in diff scans) | line in the file; resource for the joined view |
| Parquet | rows of every row group, nested lists, structs and maps, text binary values, archives stored in values | 1 for the column names, then one per row |
| PDF | text of every page, text inside forms (XObjects), form field values, invisible text (the OCR layer of scans), embedded files (`/EmbeddedFiles` and `/FileAttachment`), document properties, and offline OCR on image-only pages | line on the page |
| Images: JPEG, PNG, WebP, TIFF, GIF, HEIC/HEIF, AVIF | EXIF, IPTC, XMP, PNG/GIF comments & text chunks, and offline OCR on pixel text (enabled by default; `--no-ocr` to disable) | metadata line or OCR line |
| Video: MP4, MOV, M4V, M4A | `moov/udta`, Apple `keys`/`ilst` metadata, ISO 6709 GPS coordinates, and XMP `uuid` boxes (without decoding media frames) | metadata line |

A finding is addressed as `report.zip!/data.xlsx!/Sheet1:12`. The first row of a sheet is used as the column header, like in CSV; for a database table or a Parquet file, the column names are (`app.db!/users:12`, `export.parquet!/rows:12`). A PDF page is addressed as `report.pdf!/page-2:5`, its properties as `report.pdf!/metadata`. In GitHub annotations, SARIF and GitLab Code Quality the finding points at the file in the repository and the message names the entry; `json` and `jsonl` add a `container` field with that file. The `binary.excel`, `binary.archive`, `binary.sqlite_db` and `binary.parquet` rules still report the file itself.

`exclude_paths` and `[[scan.path_ignores]]` match the file (`**/*.docx`) as well as the entry inside it. Turn the feature off with:

```toml
[scan]
extract_containers = false
```

**Limits** per file: nesting 3, 10,000 entries (plus a separate 10,000-entry budget for SQLite and Parquet cell attachments so attachment floods do not starve later tables or archive entries), 512 MB unpacked, compression 100:1 (always allowed up to 10 MB), and archives of up to 512 MB (in Git history mode, the history blob limit). Memory use grows with the unpacked size: plan for a few times that. Nothing is written to disk.

Whatever cannot be read is counted as skipped, never reported as clean (`--fail-on-skipped` makes it fail the scan): `limit_depth`, `limit_entries`, `limit_size`, `limit_ratio`, `limit_time`, `encrypted`, `corrupt`, `unsupported`, `parser_panic`, `parser_crash`, `binary`, `ocr_unavailable`, `deleted_rows`, `old_versions`, `no_text`.

**Office files: text a reader does not see.** Deleted revisions of tracked changes (Word, OpenDocument) and text formatted as hidden in Word stay in the file. They are scanned apart from the visible text, as `memo.docx!/word/document.xml (deleted)` and `… (hidden)`, so the address tells why the value is not on the page. A hidden or very hidden sheet is addressed as `book.xlsx!/Salaries (hidden)`. Hidden rows and columns are read with their sheet. An object inserted into a document (`word/embeddings/oleObject1.bin`) is opened: the file it holds is scanned as `memo.docx!/word/embeddings/oleObject1.bin!/people.csv`. An embedded old `.xls` or `.doc` and macros (`vbaProject.bin`) are not read and are skipped as `binary`; so is an object that cannot be opened.

**ZIP: data outside the listed entries.** The directory at the end of a ZIP file names each entry once, but the file can hold more:
- an older copy of an entry with the same name (Python's `zipfile` in append mode writes one; other readers show only the last copy);
- an entry that a rewritten directory no longer lists;
- bytes appended after the end of the archive, such as a second archive.

`veripii` reads these from the bytes that no listed entry covers and reports them as `export.zip!/people.csv (deleted)` or `export.zip!/(outside entries)`. Older copies identical to the live entry are not repeated. Other binary bytes outside the entries (signing blocks, tool indexes) are passed over. Comments of the archive and of its entries are scanned as `export.zip!/(comments)`. Office files are ZIP files too and are checked the same way. `zip -u` and `zip -d` (Info-ZIP) rewrite the whole archive and leave nothing behind. To leave such data out of the report, add `"**/*(deleted)"` and `"**/*(outside entries)"` to `exclude_paths`.

**SQLite:** the file is read directly and no SQL is run. An encrypted database (or another format named `.db`/`.sqlite`) is skipped as `unsupported`.

*Deleted rows.* SQLite does not wipe a deleted or shortened row unless `secure_delete` is on; the old cell stays inside its page or on a free page until the space is reused. `veripii` reads such rows back and reports them under `app.db!/users (deleted)` (or `app.db!/(deleted)` when the rows fit more than one table). A row is read back only when its value types fit the table and its text is valid, and values that are still in the live rows are left out, so only what was really removed is reported. How much is left depends on the program: in tests, about 90% of cards removed with `DELETE` were still there with the default settings, none with `secure_delete` (the default of the `sqlite3` program on macOS), and an `UPDATE` to a value of the same length leaves nothing. The text of large deleted rows that went to overflow pages cannot be put back together; such a database is counted as skipped (`deleted_rows`). To remove deleted data, run `VACUUM`. To leave it out of the report, add `"**/*(deleted)"` to `exclude_paths`.

*`-wal` and `-journal` files.* A write-ahead log keeps every page written since the last checkpoint, and a rollback journal (also one kept with `journal_mode=PERSIST`) keeps pages as they were before a change: deleted rows are usually there in full, whatever `secure_delete` says. They are read without the schema, so rows have no column names (`app.db-wal!/rows`), and each row is reported once however many copies of its page there are. Live rows are in these files too, so a value can be reported both in `app.db` and in `app.db-wal`.

**Parquet:** read with the [`parquet`](https://crates.io/crates/parquet) crate, without Arrow; snappy, gzip, brotli, LZ4 and zstd are supported. Page sizes are checked before anything is unpacked. Row groups are read in order until the 512 MB limit; the rest is skipped as `limit_size`. Files with more than 1,000 columns are read in parts of up to 1,000 columns, each under its own address (`export.parquet!/rows, columns 1001-2000:12`). UUIDs are written as `8-4-4-4-12` hexadecimal digits. A text value that is not valid UTF-8 stops the library for the rest of its row group: that part is skipped as `corrupt`, and later row groups are still read. Encrypted files are skipped as `encrypted`; schemas nested more than 64 levels deep, a single column with more than 10,000 nested columns, and footers over 64 MB are not read either (`unsupported`, `unsupported`, `limit_size`). Release builds include Parquet support; it adds about 2.4 MB. To build without it, use `cargo build --release --no-default-features --features pdf` (Parquet files are then skipped as `unsupported`).

**Avro, ORC, and Arrow IPC / Feather:** read with pure-Rust in-memory extractors (always built in, no heavy external crates):
- **Apache Avro (`.avro`):** Object Container Files with `null`, `deflate`, `snappy` (CRC32 verified), `zstandard`, `bzip2`, and `xz` block codecs; primitives, logical types (`uuid`, `date`, `time-*`, `timestamp-*`, `decimal`), `record`, `enum`, `array`, `map`, `union`, `fixed`, and cycle-checked named schemas.
- **Apache ORC (`.orc`):** bounded protobuf PostScript/Footer/StripeFooter reader, chunked stream decompression (`NONE`, `ZLIB`, `SNAPPY`, `LZ4`, `ZSTD`), Byte RLE and Integer RLEv1/RLEv2 (`Short Repeat`, `Direct`, `Patched Base`, `Delta`), `DIRECT`/`DICTIONARY` strings, binary attachments, scalars, and nested `STRUCT`/`LIST`/`MAP`/`UNION` columns.
- **Apache Arrow IPC / Feather (`.arrow`, `.arrows`, `.feather`):** File (Feather v2), Stream (`0xFFFFFFFF`), and Feather v1 (`CTable`) formats with `LZ4_FRAME` and `ZSTD` body compression, dictionary batches (`isDelta`), `Utf8View`/`BinaryView`, scalars, binary attachments, and nested types.

All three emit TSV rows with column headers (`!/rows`), keep decompressed buffers and row chunks in `Zeroizing` memory, enforce the 100:1 compression-ratio limit on compressed stream decompression and the 512 MB unpacked limit before allocating or appending row text, and reject recursive schemas or more than 10,000 columns (`unsupported`). In `veripii hook`, `veripii mcp`, and `veripii watch`, files whose contents are recognized and opened as Avro, ORC, or Arrow/Feather are judged by their extracted contents rather than blindly blocked by `binary.database_backup` (unopened dumps and fake extensions such as HDF5 renamed to `.arrow` or pickle renamed to `.avro` remain blocked). Clean `.arrow`, `.avro`, and `.orc` files inside a `.zip` archive are still blocked by `binary.database_backup` in the hook because the check runs on the top-level file path.

**PDF:** read with [`hayro`](https://crates.io/crates/hayro-interpret) in a separate process. A PDF page is a small program (forms that draw other forms, streams that unpack to gigabytes), and the library cannot be stopped from outside, so `veripii` starts itself again for each PDF file and stops that process after 30 seconds (`limit_time`). On Linux the process also gets a memory limit of 2 GB on top of the file size. If it crashes, for example when it runs out of memory, only that file is lost (`parser_crash`). Spaces and line breaks are restored from where the letters are placed, as many PDFs have no space characters. Files that open only with a password are skipped as `encrypted`; files that are only protected against editing are read. Embedded files (`/Names /EmbeddedFiles` and `/FileAttachment` annotations) are extracted and scanned recursively under container limits. Pages that hold only pictures without an OCR layer are rasterized (up to 20 pages per PDF) and passed through offline OCR (`--no-ocr` to disable); when OCR finds no text or no local OCR backend is available, those pages are skipped as `no_text`. Not read yet: layers that are turned off and hidden annotations.

*PDF: earlier versions and covered text.* A program that saves a PDF quickly, fills in a form or signs it appends the changes to the end of the file; the earlier version stays in front of them. `veripii` reads up to 16 earlier versions, the newest first, and reports lines that are not in the current version as `invoice.pdf!/page-1 (deleted)` or `invoice.pdf!/metadata (deleted)`. If the earlier versions cannot all be read (out of time or of the size limit, or the reader fails on them), the current one is still reported and the file gets `invoice.pdf!/(old versions)` skipped as `old_versions`. A dark box drawn over text hides it on screen but leaves it in the file. Words that such a box, drawn after them, covers completely are reported apart, as `invoice.pdf!/page-1 (hidden)`. Light and see-through boxes (shading, highlights) do not count, and a word only partly covered stays in the visible text. To really remove text, use a redaction tool that deletes it (for example *Redact* in Acrobat) and save the file as a new one, not as an update. To leave such text out of the report, add `"**/*(deleted)"` or `"**/*(hidden)"` to `exclude_paths`. Release builds include PDF support; it adds about 3.6 MB. To build without it, use `cargo build --release --no-default-features --features parquet` (PDF files are then skipped as `unsupported`).

**E-mail:** a message is addressed as `order.eml!/body` and `order.eml!/people.csv` for an attachment; in a mailbox as `Inbox!/message-3/body`, and an attached message as `order.eml!/reply.eml/body`. From, To, Cc and the other header fields, and the recipients of an Outlook message, are not scanned: each message has them, so a sender's name and address would be a finding in every one. A mailbox is found by its name (`.mbox`) or by its first lines (a `From ` line, then a header field), as Thunderbird names its mailboxes `Inbox` or `Sent`. Messages are read with [`mail-parser`](https://crates.io/crates/mail-parser): UTF-8, UTF-7, UTF-16 and the single-byte character sets (ISO-8859, Windows, KOI8) are decoded; in multi-byte Asian sets (Shift_JIS, Big5, GB18030 and others) only the ASCII text, such as card numbers and addresses, comes through. Outlook `.pst` files are not opened.

**Not opened yet:** old `.doc`/`.xls`/`.ppt` and Outlook `.pst`.

**Filenames & directory paths:** file, directory, and archive entry names are also scanned by default (`scan_filenames = true`, disable with `--no-scan-filenames` or `scan.scan_filenames = false`), reporting matches with no line number (`line: None`).

**Offline OCR:** enabled by default (`scan.ocr = true`, disable with `--no-ocr`) for JPEG, PNG, WebP, TIFF, GIF, HEIC/HEIF, AVIF, and PDF pages without a text layer. Uses local `tesseract` (`VERIPII_TESSERACT_BIN` or on `PATH`) or macOS Apple Vision (`swiftc`), piping image bytes via stdin without writing scanned images to disk. On macOS without `tesseract`, the Apple Vision helper binary is compiled on demand and cached in `$TMPDIR` during `veripii scan` or `veripii hook install`; agent hooks (`veripii hook`) only reuse that cached helper so they stay within the 10 s hook timeout (re-run `veripii scan` or `veripii hook install` if `$TMPDIR` is cleared).

## Container Images

`veripii scan image` checks a container image without Docker running and without unpacking it to disk. It reads an image saved to a file:

```bash
docker save -o app.tar ghcr.io/org/app:1.2      # or: podman save -o app.tar ...
skopeo copy docker://ghcr.io/org/app:1.2 oci:app # an OCI image layout folder
veripii scan image --input app.tar
veripii scan image --input app --base-image base.tar --format sarif > image.sarif
```

**What is checked**
- **Every layer, not only the final file system.** A file deleted by a later layer (`RUN rm`) is still in the image: anyone who pulls it can read it. Such files are reported as `app.tar!/3d971ddbca23/app/customers.csv (deleted)`, and older versions of a file that a later layer overwrote as `… (replaced)`. The 12 characters after the file name are the start of the layer digest.
- **The image settings:** environment variables (`app.tar!/config (env)`), labels (`(labels)`), the entry point, command and health check (`(entrypoint)`), and the build commands of every layer (`(history)`), where `ENV`, `ARG` and `RUN` values stay.
- **Documents and archives inside layers** are opened as in `scan fs` (`…/app/report.docx!/word/document.xml`). The `binary.*` rules, which flag a database or archive kept in a repository, do not apply inside an image: packages ship such files.

**Formats:** `docker save` (Docker 25 and later write an OCI layout inside it; older archives with `manifest.json` work too), `podman save`, `skopeo copy … docker-archive:` and OCI image layouts as a tar or a folder. Layers can be gzip, zstd or plain tar. The digest of every layer is checked; a layer that does not match is skipped as `corrupt` and the others are read. For an image built for several platforms, the first one is read; choose another with `--platform linux/arm64`.

**Base image:** `--base-image base.tar` (repeatable) leaves out the layers the image shares with its base, so only what your build added is reported. Base files that your layers delete or replace are not reported either: their content came from the base. Save the base with `docker save -o base.tar alpine:3`. The base's layers are neither checked nor read, so an image saved without them still works. The report says how many layers were left out: `base_image: 1 of 3 layers skipped` in the terminal, a **Base image** line in Markdown and HTML, `"base_image": {"layers": 3, "skipped_layers": 1}` in the JSON and JSON Lines summary, `baseImage` in the SARIF run properties. These layers do not count as not scanned (`--fail-on-skipped`). If no layer matched, the base is probably the wrong one: veripii prints a warning to stderr and scans every layer.

**Noise from installed software:** names and email addresses in the documentation, licences, headers and package databases of installed software (`usr/share/doc`, `usr/share/licenses`, `usr/share/man`, `usr/include`, `usr/lib/gcc`, `lib/apk/db`, `var/lib/dpkg`, `var/lib/rpm`, Python `.dist-info` and similar) are not reported, inside images and other archives. Cards, IBANs, national IDs and other data are still found there. `--no-path-ignores` turns this off. On `alpine:3` the scan reports one WARN; on `rust:1.100.1-alpine` (1 GB) it takes about a second and 75 MB of memory.

**Limits:** files over 10 MB are skipped as `limit_size`, programs and other binary files as `binary` after reading their first 8 KB, and at most 1,000,000 files are read per image (`limit_entries`). Symbolic links and devices are not read. The file is read in place, layer by layer; nothing is written to disk.

**In CI:** save the image in the build job and scan the file. The GitHub Action takes it as the `image` input (see [GitHub Action](#github-action)); for GitLab, include [templates/gitlab/veripii-image.gitlab-ci.yml](templates/gitlab/veripii-image.gitlab-ci.yml), which scans `image.tar` left as an artifact by an earlier job:

```yaml
include:
  - local: ci/veripii-image.gitlab-ci.yml # your copy of templates/gitlab/veripii-image.gitlab-ci.yml

build_image:
  stage: build
  # Pin the Docker images by digest.
  image: docker:<version>@sha256:<digest>
  services:
    - docker:<version>-dind@sha256:<digest>
  script:
    - docker build -t app:ci .
    - docker save -o image.tar app:ci
  artifacts:
    paths: [image.tar]
    expire_in: 1 day

veripii_image_scan:
  needs: [build_image]
  variables:
    VERIPII_IMAGE_INPUT: image.tar  # the default
    VERIPII_BASE_IMAGES: ""         # saved base images, separated by spaces
    VERIPII_PLATFORM: ""            # os/arch[/variant] of a multi-platform image
```

The job writes `veripii-image.sarif` as an artifact, fails on `HARD_BLOCK` and `BLOCK` findings (exit code `1`) and is allowed to fail on `WARN` only (exit code `3`), like the merge request template. It needs `v0.5.0` or newer.

### From a registry (`veripii-net` build)

The `veripii` binary has no network code: `veripii scan image ghcr.io/org/app:1.2` is refused with exit code `2` and a hint to save the image first. The `veripii-net` build downloads the image itself, without Docker. Get it from the `veripii-net-<version>-<target>` release archives, or build it with `cargo build --release --locked --bin veripii --features net`.

```bash
veripii-net scan image ghcr.io/org/app:1.2
veripii-net scan image registry.gitlab.com/group/app@sha256:<digest> --platform linux/arm64
veripii-net scan image ghcr.io/org/app:1.2 --base-image alpine:3.22 --format sarif > image.sarif
veripii-net scan image --input app.tar --base-image alpine:3.22   # a saved image, a base from the registry
```

- **What is downloaded:** the manifest; for an image built for several platforms, one platform (the first one, or `--platform`); the image settings and the layers. Each blob is checked against its sha256 digest and its size while it arrives, and an image named by `@sha256:` must match that digest. Anything that does not match stops the scan with exit code `2`.
- **Where it goes:** a temporary folder that only you can read (in `$TMPDIR`), removed when the scan ends. At most 16 GB of layers per image. The scan itself is the same as for `--input`; addresses name the manifest digest: `ghcr.io/org/app@sha256:…!/3d971ddbca23/app/customers.csv (deleted)`.
- **Base image by reference:** `--base-image alpine:3.22` reads only the base's manifests and settings. The layers your image shares with it are neither downloaded nor scanned. An existing file path is still read as a saved image.
- **Network:** HTTPS only, with rustls and the Mozilla root certificates built into the binary (plain HTTP only for a registry on `localhost` or `127.0.0.1`). `HTTPS_PROXY` and `NO_PROXY` are respected. Redirects are followed by `veripii-net` itself: blobs that a registry serves from another host (a CDN or object storage) are fetched without the token, and a redirect from HTTPS to HTTP is refused.

**Credentials** are never taken as arguments, where other users could see them in the process list. Public images need none: `veripii-net` asks for an anonymous token, as `docker pull` does. For private images, in this order:

| Where | What is used |
| :--- | :--- |
| Your computer | `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`) after `docker login`: an `auths` entry for the registry, or the credential helper named in `credHelpers` or `credsStore` (`docker-credential-desktop`, `-osxkeychain`, `-wincred`, `-pass`) |
| GitHub Actions | `GITHUB_TOKEN`, for `ghcr.io` only. The job needs `permissions: packages: read`; a private package must also give the repository access |
| GitLab CI | `CI_REGISTRY_USER` and `CI_REGISTRY_PASSWORD`, or else `CI_JOB_TOKEN`, for the registry named by `CI_REGISTRY` only |

Tokens and passwords stay in memory that is wiped after use and never appear in messages. Errors name where the credentials came from (`docker config.json`, `GITHUB_TOKEN`, `CI_REGISTRY_USER and CI_REGISTRY_PASSWORD`), never their values.

GitHub Actions, after the image is pushed (install `veripii-net` from the release archive first):

```yaml
permissions:
  contents: read
  packages: read
steps:
  - name: Scan the pushed image
    env:
      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    run: veripii-net scan image "ghcr.io/org/app:${{ github.sha }}" --format sarif > image.sarif
```

GitLab CI, on a runner without Docker:

```yaml
scan-image:
  stage: test
  script:
    - veripii-net scan image "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"
```

## Git Hooks (`pre-push` and `pre-receive`)

These commands need veripii `v0.3.0` or newer.

Both commands check every commit and annotated tag message that the push would add, so a value that one commit adds and a later commit removes is still found. `BLOCK` and `HARD_BLOCK` findings reject the push; `WARN` findings do not.

| Where | Command | Template | Limits |
| :--- | :--- | :--- | :--- |
| Developer machine | `veripii scan pre-push "$@"` | [templates/hooks/pre-push](templates/hooks/pre-push) | `git push --no-verify` skips it |
| Self-managed Git server (GitLab, GitHub Enterprise Server, plain Git) | `veripii scan pre-receive` | [templates/hooks/pre-receive](templates/hooks/pre-receive) | Installed by the server administrator |

GitHub.com and GitLab.com do not run your own server hooks. There a CI scan can only block the merge: the data is already on the server. Use `pre-push` together with CI.

```bash
cp templates/hooks/pre-push .git/hooks/pre-push && chmod +x .git/hooks/pre-push
```

* **Fail closed:** an error, a missing object, unexpected input, or a timeout rejects the push. `--fail-open` lets it through with a warning instead, but never when a finding was already reported. It cannot cover a crash of the process.
* **Timeout:** off by default. `--timeout <SECONDS>` sets one (GitHub Enterprise Server allows 5 seconds for all hooks together).
* **Skipped files** (binary, too large, documents) are named in the outcome but do not reject the push. Add `--fail-on-skipped` to reject them.
* **What is not checked:** branch and tag names, and commits the receiving side already has (`pre-push` trusts your remote-tracking refs of that remote).
* A tag that points to a file or a tree instead of a commit is rejected.
* `--unsafe-unredacted` is refused in both commands.
* The server hook reads `veripii.toml` from its working directory, never from the pushed commits. Pass `--config` to use a server-side file.

### With the pre-commit framework

```yaml
repos:
  - repo: https://github.com/SecH0us3/veripii
    rev: v0.22.2
    hooks:
      - id: veripii-pre-push
```

Then run `pre-commit install --hook-type pre-push`. The framework does not pass Git's ref list to hooks, so it is weaker than the plain hook. Observed with pre-commit 4.7.0: when several branches are pushed at once, only one of them is reported to the hook, and pushing a tag of an already pushed commit does not run it. Use the plain `pre-push` hook when you need full coverage.

## AI Agents (Claude Code, Codex, Cursor)

`veripii` can run as a [Claude Code hook](https://code.claude.com/docs/en/hooks), so that personal data and card numbers are stopped before they reach the model. It needs veripii `v0.4.0` or newer and Claude Code `2.1.295` or newer.

```bash
veripii hook install --agent claude               # this project (.claude/settings.json)
veripii hook install --agent claude --scope user  # all your projects
veripii hook install --agent claude --scope user --absolute-path  # full path of this binary
```

The command shows the entries it will add or change and asks before writing. Other settings are kept. Running it again with or without `--absolute-path` changes the existing entries instead of adding new ones.

> [!WARNING]
> **The command must be found.** If the shell that runs the hook cannot find `veripii` (exit code `127`), Claude Code shows nothing and lets the prompt or tool call through: `onFailure` does not cover a command that does not start. `hook install` warns when `veripii` is not on `PATH`.

The project scope writes `.claude/settings.json`, which is usually committed: everyone who opens the project then needs `veripii` on their `PATH`, so it names the command, not a path on your machine. For the user scope, and for agents started outside a shell (from the Dock, the Start menu or an IDE), which may not see your shell `PATH`, use `--absolute-path`: the entries then run this binary by its full path, such as `/opt/homebrew/bin/veripii hook --agent claude` (a link on `PATH` is preferred to the file it points to, so the path survives upgrades). On macOS and Linux a path with spaces is quoted. On Windows such a path is refused, because the agent may run the hook in PowerShell, which does not start a quoted program with arguments: put `veripii` on `PATH` or in a folder without spaces.

| Moment | What is checked | On a `BLOCK` or `HARD_BLOCK` finding |
| :--- | :--- | :--- |
| You send a prompt | the text and files you mention with `@` | the prompt is blocked and not echoed back |
| Claude reads a file | the file content | the read is denied |
| Claude runs a command, writes a file or calls an MCP tool | the arguments | the call is denied |
| A tool returns output | every string in the output | the lines are hidden before the model sees them |

* `WARN` findings pass. `veripii:allow` works. `veripii.toml` is read from the project directory.
* Documents, archives and databases that `veripii` can open (see [Archives, Office Files and Databases](#archives-office-files-and-databases)) are checked by what is inside them. A finding names the place, such as `report.pdf!/page-2, line 5`, never the value. If a part cannot be checked (`encrypted`, `corrupt`, `limit_*`, `parser_crash` and similar), reading the file is denied. Embedded old `.xls`/`.doc` objects and macros, PDF pages without text when OCR finds nothing, images when no local OCR backend is available (`ocr_unavailable`) or OCR finds no text, earlier PDF versions that ran out of time (`old_versions`) and large deleted SQLite rows (`deleted_rows`) are allowed with a warning. A PDF file gets 5 seconds instead of 30.
* Formats `veripii` cannot open yet (`.doc`, `.xls`, `.ppt`, `.pst`, Access, database dumps and backups, and similar) are denied. So is every document, archive and database when `extract_containers = false`.
* Files over 10 MB are denied. Images are checked for metadata and via offline OCR when available (images without text or without a local OCR backend, and other binary files, are allowed with a warning).
* If the hook fails or times out, `"onFailure": "block"` in the installed entries stops the prompt or tool call. Older Claude Code versions ignore it and let the action through.

**Limits.** Hooks are a safety net, not a complete boundary:

* Output of a **failed** command cannot be replaced, so it reaches the model.
* If the hook crashes or times out *after* a tool ran, the output is not hidden.
* Names of JSON fields in tool output are not checked, only their values.
* When no local OCR backend (`tesseract` or macOS Apple Vision) is installed, or `--no-ocr` is set, image pixel text is not read.
* Only files mentioned with `@` are checked; MCP resources mentioned with `@` are not.
* A blocked prompt may stay in the local Claude Code history.
* The agent can edit `veripii.toml` or the hook settings, or rewrite data (for example with Base64) before printing it.

Tested with Claude Code `2.1.331`. The [MCP server](#mcp-server) works with any MCP client.

### Codex and Cursor

> [!WARNING]
> These hooks follow the [Codex](https://learn.chatgpt.com/docs/hooks) and [Cursor](https://cursor.com/docs/hooks) documentation as of December 2026. The installed entries were run with the events these pages describe, but not yet with a running Codex or Cursor.

```bash
veripii hook install --agent codex                # .codex/hooks.json; --scope user: $CODEX_HOME or ~/.codex/hooks.json
veripii hook install --agent cursor               # .cursor/hooks.json; --scope user: ~/.cursor/hooks.json
```

`--absolute-path` works for both, as for Claude Code. Cursor is usually started from the Dock or the Start menu, so its user hooks may not see your shell `PATH`.

The checks are those of the Claude Code hook. What each agent lets a hook do differs:

| Moment | Codex | Cursor |
| :--- | :--- | :--- |
| You send a prompt | the text and files you mention with `@`; the prompt is blocked | the text, files mentioned with `@` and attached files; the prompt is blocked |
| The agent reads a file | Codex reads files with commands: see the last row | the file is checked before the read, which is denied |
| A command, a file edit (`apply_patch` in Codex) or an MCP call | the arguments; the call is denied | the arguments, and project files the command names (`cat users.csv`); the call is denied |
| A tool returns output | **the whole output** is replaced with the reason, because Codex cannot replace single lines | only MCP output: lines are hidden. Command output cannot be changed, so it is checked only through the files the command names |

* **Codex** runs a new or changed hook only after you trust it: open Codex and review it with `/hooks`. Until then nothing is checked. Project hooks (`.codex/hooks.json`) are read only in a project you trust. Codex documents no setting that blocks when the hook crashes, times out or cannot be started. A Codex hook that answers in a way Codex does not support is ignored and the action goes ahead, so `veripii` writes only documented fields. Files that are allowed but not checked (pictures, binary files) pass without a warning, because Codex has no place to show one.
* **Cursor** entries use `"failClosed": true`, so a crash or timeout of the hook blocks the prompt, read or call. In early 2026 Cursor users [reported](https://forum.cursor.com/) that a denied file read was still carried out; add sensitive files to `.cursorignore` as well. Checking shell command arguments is best effort: single, double, and ANSI-C (`$'...'`) quoting are parsed, but shell variables, globs, command substitutions (`cat $(ls *.csv)`), generated names, and scripts cannot be resolved statically.
* **Cursor CLI** (`cursor-agent`): according to Cursor staff on the [forum](https://forum.cursor.com/t/cursor-cli-2026-11-05-macos-user-level-cursor-hooks-json-is-never-loaded-project-level-cursor-hooks-json-works/177989) (November 2026), the non-interactive mode (`-p`) does not run `beforeSubmitPrompt`, so prompts are not checked there; file reads and tool calls still go through `preToolUse`. Users also reported that the CLI does not load `~/.cursor/hooks.json`: install with the project scope for the CLI.

## MCP Server

`veripii mcp` is an [MCP](https://modelcontextprotocol.io) server over stdio. It gives an AI agent tools to check text, files and diffs before it writes, commits or sends them. It works with clients that have no hooks: the chat in Claude Desktop, Cursor, Codex and others.

It is a convenience, not a guard: the model decides whether to call a tool. To stop data reaching the model, use the [Claude Code hook](#ai-agents-claude-code-codex-cursor).

With the Claude Code hook installed, the server is rarely needed there: the hook checks the arguments of every MCP call too, so a `scan_text` or `redact_text` call that carries personal data is denied like any other call. Use the server in clients without hooks.

| Tool | Input | What it does |
| :--- | :--- | :--- |
| `scan_text` | `text`, optional `name` (such as `people.csv`, to pick table rules) | checks the text |
| `scan_file` | `path` inside the project folder | checks the file; documents, archives, databases and PDF files are opened as in [Archives, Office Files and Databases](#archives-office-files-and-databases) |
| `scan_diff` | `diff` (the output of `git diff`) | checks the lines the diff adds; binary files are reported as not checked |
| `redact_text` | `text`, optional `name`, optional `mode` (`marker` or `pseudonymize`) | returns the text with each value replaced by a marker such as `[veripii:pci.pan]` or a consistent, format-safe 12-hex pseudonym (`<PREFIX>_<hex12>` / `user_<hex12>@example.invalid`; default: `marker`); returns `unchecked` with empty `redacted_text` when `name` matches `exclude_paths` |
| `read_redacted_file` | `path` inside the project folder, optional `mode` (`pseudonymize` or `marker`), `offset_lines`, `offset_bytes`, `limit_lines`, `max_bytes` | safely reads a UTF-8 text file with PII/PCI replaced (default: `pseudonymize`); scans and validates the entire file before slicing; refuses binary, container, and `exclude_paths` files without leaking bytes; caps returned `findings` per page (with `total_findings` and `findings_truncated`) |

Two prompts run a check when **you** pick them, so the result does not depend on the model deciding to call a tool:

| Prompt | Argument | What reaches the chat |
| :--- | :--- | :--- |
| `check_file` | `path` | the verdict and findings for the file |
| `check_text` | `text` | the verdict and findings only, not the text |

Each tool returns a verdict (`clean`, `warn`, `block`, `hard_block`, or `unchecked` when nothing was found but a part could not be read or the path is excluded), the findings with rule, place, line and column, the parts that were skipped, and a one-line summary. It never returns a found value (except redacted/pseudonymized output from `redact_text` and `read_redacted_file`). If a match cannot be replaced in place, `redact_text` and `read_redacted_file` hide the whole line, and if that is not enough, the whole text. In `pseudonymize` mode, tokens are deterministic within a single MCP session (and across separate CLI/MCP runs only when `VERIPII_FINGERPRINT_KEY` is set); lines or files explicitly suppressed by `veripii:allow`, `path_ignores`, or built-in metadata ignores (such as `LICENSE` or `AUTHORS`) are left unredacted.

`scan_file` and `read_redacted_file` read only files inside the folders given with `--root DIR` (one or more, `--root A B` or `--root A --root B`), after following symbolic links; `tools/list` names these folders, so the model does not ask for other access first. Without `--root` the current folder is used; the server refuses to start in the root of the disk, which is where desktop apps start it. The first folder's `veripii.toml` applies, as for the hook. Files and texts over 10 MB are refused. Rules are loaded once, so a call takes milliseconds instead of a new process per check.

### Claude Desktop

In a Claude Desktop chat, whatever you paste or attach reaches the model at once: no MCP server can stop that. The server lets you or the model check text and files **before** you share them.

The easiest way is the extension: download `veripii-<version>.mcpb` from the [release](https://github.com/SecH0us3/veripii/releases), open it with Claude Desktop, and choose the folders whose files may be checked. It holds veripii for macOS on Apple silicon and Windows x64; Macs with Intel processors use `veripii mcp install` instead.

With `veripii` already installed:

```bash
veripii mcp install --client claude-desktop --root ~/Documents --root ~/src/project
```

The command writes the full path to `veripii` and the folders into `claude_desktop_config.json`, after showing the change and asking. Quit Claude Desktop completely and open it again.

Tested with Claude Desktop `18.35363.2` on macOS:

* The model calls the tools when you ask for a check, such as "check customers.csv with veripii". It did not call them on its own: Claude Desktop loads tools of local servers only when the model looks for them.
* The extension installs by opening the file, and its binary runs although it is not notarized.
* The prompts (`check_file`, `check_text`) follow the MCP specification but have not been tried in Claude Desktop yet.

### Other clients

```bash
claude mcp add veripii -- veripii mcp                # Claude Code
veripii mcp install --client cursor                  # .cursor/mcp.json; --scope user: ~/.cursor/mcp.json
veripii mcp install --client codex --scope user      # $CODEX_HOME or ~/.codex/config.toml; default: .codex/config.toml
```

A project file is usually shared, so it names the command `veripii`; a user file names the full path, because apps started from the Dock or the Start menu may not see your shell `PATH`. For Codex, the entry is added at the end of `config.toml` and the rest of the file is kept as it is. Cursor and Codex start the server in the project folder according to their documentation; this was not tested, so pass `--root` if `scan_file` cannot find your files.

By hand, in Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`) and other clients that use the same format:

```json
{
  "mcpServers": {
    "veripii": {
      "command": "/opt/homebrew/bin/veripii",
      "args": ["mcp", "--root", "/path/to/project", "/another/folder"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.veripii]
command = "veripii"
args = ["mcp"]
```

Tested with Claude Code `2.1.331`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Clean (or only `WARN` findings when `--warn-exit-code` is not set) |
| `1` | `HARD_BLOCK` or `BLOCK` findings present (or `veripii:allow` when `--fail-on-inline-allow` is set) |
| `2` | Configuration, git (including shallow clone), or runtime error |
| `3` | `WARN` findings present when `--warn-exit-code` is enabled (e.g. GitLab `allow_failure: exit_codes: [3]`) |

## Documentation & Integrations

* Architecture diagrams (overview and detailed pages): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
* Original design & Threat Model: [docs/RFC-001-architecture.md](docs/RFC-001-architecture.md)
* Security Policy & Vulnerability Reporting: [SECURITY.md](SECURITY.md)
* Agent instructions (`README` <-> `--help` sync): [AGENTS.md](AGENTS.md)
* GitHub Actions workflow template: [templates/github/veripii-pr.yml](templates/github/veripii-pr.yml)
* GitLab CI template (requires `v0.2.0+` musl release; stores `veripii.sarif` as a regular artifact): [templates/gitlab/veripii.gitlab-ci.yml](templates/gitlab/veripii.gitlab-ci.yml)
* GitLab CI template for a saved container image (requires `v0.5.0` or newer; stores `veripii-image.sarif`): [templates/gitlab/veripii-image.gitlab-ci.yml](templates/gitlab/veripii-image.gitlab-ci.yml)
* Pre-commit hooks: [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)
* Git hook templates: [templates/hooks](templates/hooks)

### GitLab CI Code Quality Example

> **Note:** `--format gitlab-codequality` needs veripii `v0.3.0` or newer. [templates/gitlab/veripii.gitlab-ci.yml](templates/gitlab/veripii.gitlab-ci.yml) does not use it yet and still stores SARIF as a regular artifact.

```yaml
  script:
    - veripii --ai --warn-exit-code --format gitlab-codequality scan ci > gl-code-quality-report.json
  allow_failure:
    exit_codes:
      - 3
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

## Detected Data Types & Rules

Run `veripii rules list` to inspect all built-in rules, categories, and `--only` / `--exclude` aliases (including region aliases `us`, `eu`, `uk`, `br`, `cis`/`ru`, `ca`, `in`, `au`, `sg`, `jp`, `apac`).

| Rule ID | Category | `--only` Alias | Validation / Check | Default Verdict |
| :--- | :--- | :--- | :--- | :--- |
| `pci.pan` | `pci` | `card`, `pan` | Payment card PAN (Luhn checksum + BIN/length) | `HARD_BLOCK` |
| `pci.track1` | `pci` | `track`, `track1` | Payment card Track 1 magnetic stripe (ISO/IEC 7813, Luhn + expiry) | `HARD_BLOCK` |
| `pci.track2` | `pci` | `track`, `track2` | Payment card Track 2 magnetic stripe (ISO/IEC 7813, Luhn + expiry) | `HARD_BLOCK` |
| `pci.iban` | `pci` | `iban` | International Bank Account Number (ISO 7064 mod 97) | `HARD_BLOCK` |
| `pci.swift_bic` | `pci` | `swift`, `bic` | SWIFT / BIC bank identifier code (ISO 9362, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `pci.cvv` | `pci` | `cvv` | Card verification value (CVV/CVC, explicit key-value context) | `HARD_BLOCK` |
| `pci.banking_pin` | `pci` | `pin`, `banking_pin` | Banking / card PIN with explicit context | `HARD_BLOCK` (with context) / `WARN` (without) |
| `pci.us_aba` | `pci` | `aba` | US ABA Routing Transit Number (3-7-1 checksum, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `us.ssn_dashed` | `national_id` | `ssn` | US Social Security Number (`XXX-XX-XXXX`) | `HARD_BLOCK` |
| `us.ssn_plain` | `national_id` | `ssn` | US SSN without dashes (9 digits, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `us.itin` | `national_id` | `itin` | US Individual Taxpayer Identification Number | `HARD_BLOCK` |
| `us.npi` | `national_id` | `npi` | US National Provider Identifier (NPI, Luhn 80840, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `us.mbi` | `national_id` | `mbi`, `medicare` | US Medicare Beneficiary Identifier (MBI, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `us.dea` | `national_id` | `dea` | US DEA registration number (checksum, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.fr_nir` | `national_id` | `nir` | French NIR / INSEE number (mod 97, incl. `2A`/`2B`) | `HARD_BLOCK` |
| `eu.fr_siren` | `national_id` | `siren`, `siret` | French SIREN / SIRET (Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.it_cf` | `national_id` | `cf` | Italian Codice Fiscale (checksum) | `HARD_BLOCK` |
| `eu.it_piva` | `national_id` | `piva` | Italian Partita IVA (Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.de_steuer_id` | `national_id` | `steuer` | German Steuer-IdNr (ISO 7064 mod 11,10, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.de_rvnr` | `national_id` | `rvnr` | German Rentenversicherungsnummer (RVNR, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.de_kvnr` | `national_id` | `kvnr` | German Krankenversichertennummer (KVNR / eGK, Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.pl_pesel` | `national_id` | `pesel` | Polish PESEL (checksum, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.nl_bsn` | `national_id` | `bsn` | Dutch BSN (11-proof checksum, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.nl_btw` | `national_id` | `btw` | Dutch BTW-identificatienummer (`NL...B..`, mod 97) | `HARD_BLOCK` |
| `eu.uk_nino` | `national_id` | `nino` | UK National Insurance Number (NINO, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.es_dni_nie` | `national_id` | `dni`, `nie` | Spanish DNI / NIE / NIF K/L/M (control letter, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.es_nuss` | `national_id` | `nuss`, `naf` | Spanish Social Security Number (NUSS / NAF, mod 97, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.se_personnummer` | `national_id` | `personnummer` | Swedish Personnummer (Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `eu.ch_ahv` | `national_id` | `ahv`, `avs` | Swiss AHV / AVS number (`756.XXXX.XXXX.XX`, EAN-13) | `HARD_BLOCK` |
| `eu.ehic` | `national_id` | `ehic` | European Health Insurance Card (EHIC, ISO 7812 Luhn) | `HARD_BLOCK` |
| `uk.nhs` | `national_id` | `nhs` | UK NHS / NI H&C number (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `uk.driving_licence` | `national_id` | `dvla` | UK DVLA driving licence number (context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `uk.utr` | `national_id` | `utr` | UK HMRC Unique Taxpayer Reference (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `uk.chi` | `national_id` | `chi` | UK Scotland CHI number (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `uk.vat` | `national_id` | `uk_vat` | UK VAT registration number (`GB` + mod 97) | `HARD_BLOCK` |
| `id.mrz_td3` | `national_id` | `mrz`, `passport` | ICAO 9303 TD3 passport machine-readable zone (line 2, 4 check digits) | `HARD_BLOCK` |
| `id.mrz_td1` | `national_id` | `mrz`, `mrz_td1` | ICAO 9303 TD1 ID card machine-readable zone (line 2, check digits) | `HARD_BLOCK` |
| `ru.snils` | `national_id` | `snils` | Russian SNILS (mod 101, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `ru.inn` | `national_id` | `inn` | Russian individual INN (12 digits, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `ru.oms` | `national_id` | `oms`, `enp`, `phi`, `medical` | Russian OMS medical insurance policy (16-digit ENP with checksum) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `ua.rnokpp` | `national_id` | `rnokpp`, `ipn` | Ukrainian RNOKPP / IPN (10 digits, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `kz.iin` | `national_id` | `iin` | Kazakhstan IIN (12 digits, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `ca.sin` | `national_id` | `sin` | Canadian Social Insurance Number (Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.cpf` | `national_id` | `cpf` | Brazilian CPF (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.cns` | `national_id` | `cns` | Brazilian Cartao Nacional de Saude (CNS, mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.cnh` | `national_id` | `cnh` | Brazilian Driver Licence (CNH, mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.pis` | `national_id` | `pis`, `pasep`, `nit` | Brazilian PIS / PASEP / NIT (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.cnpj` | `national_id` | `cnpj` | Brazilian CNPJ (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `br.titulo_eleitor` | `national_id` | `titulo`, `titulo_eleitor` | Brazilian Titulo de Eleitor (mod 11, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `in.aadhaar` | `national_id` | `aadhaar`, `aadhar` | Indian Aadhaar (Verhoeff checksum, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `au.tfn` | `national_id` | `au`, `apac` | Australian Tax File Number (TFN, 8 or 9 digits, mod 11, context required) | `HARD_BLOCK (requires context keyword)` |
| `au.medicare` | `national_id` | `au`, `apac` | Australian Medicare card number (10 or 11 digits, mod 10, context required) | `HARD_BLOCK (requires context keyword)` |
| `in.pan` | `national_id` | `in`, `apac` | Indian Permanent Account Number (PAN, uppercase, context required) | `HARD_BLOCK (requires context keyword)` |
| `sg.nric` | `national_id` | `sg`, `apac` | Singapore NRIC / FIN (`S`/`T`/`F`/`G`/`M`, mod 11, context required) | `HARD_BLOCK (requires context keyword)` |
| `jp.my_number` | `national_id` | `jp`, `apac` | Japanese My Number / Individual Number (12 digits, mod 11, context required) | `HARD_BLOCK (requires context keyword)` |
| `contact.email` | `contact` | `email` | Email address (filters Retina `@1x/@2x/@3x/@4x` assets) | `WARN` (heuristic-verifiable) |
| `contact.phone_e164` | `contact` | `phone` | International phone number (E.164) | `WARN` (heuristic-verifiable) |
| `contact.person_name_field` | `contact` | `name` | Structured personal name / cardholder / FIO field | `WARN` (heuristic-verifiable) |
| `contact.person_full_name` | `contact` | `name`, `full_name`, `person_name` | Popular US & European full name (Latin, Cyrillic, Greek; diacritics, hyphens, apostrophes) | `WARN` (heuristic-verifiable) |
| `contact.imei` | `contact` | `imei` | Mobile device IMEI (15 digits, Luhn, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `contact.vin` | `contact` | `vin` | Vehicle Identification Number (VIN, ISO 3779, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `contact.imsi` | `contact` | `imsi` | Subscriber IMSI (15 digits, valid MCC, context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `contact.mac_address` | `contact` | `mac` | Device MAC address (context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `contact.user_ip` | `contact` | `ip` | Routable public IPv4 address with user/client context | `WARN` (heuristic-verifiable) |
| `contact.gps_location` | `contact` | `gps`, `geo` | Precise GPS coordinates (`latitude`/`longitude`) | `WARN` (heuristic-verifiable) |
| `contact.dob` | `contact` | `dob` | Date of birth field (DOB) | `WARN` (heuristic-verifiable) |
| `contact.physical_address` | `contact` | `address` | Structured physical / home / billing address field | `WARN` (heuristic-verifiable) |
| `contact.security_qa` | `contact` | `security_qa`, `maiden_name` | Mother's maiden name / security question answer (context required) | `HARD_BLOCK` (with context) / `WARN` (without) |
| `contact.special_category_gdpr` | `contact` | `gdpr_special`, `health` | GDPR Art. 9 special category data (health, biometric, ethnicity, religion) | `WARN` (heuristic-verifiable) |
| `composite.multi_pii_line` | `contact` | *(auto)* | Escalation when >= 2 distinct non-overlapping uncertain PII rules match on the same line (configurable via `name_email_line` when only name + email) | `BLOCK` |
| `composite.pii_table_dump` | `contact` | *(auto)* | CSV/TSV dump with >= 3 PII header columns and >= 3 data rows | `BLOCK` |
| `composite.bulk_emails` | `contact` | *(auto)* | > 50 distinct email addresses in a built-in path-ignored metadata file (except `AUTHORS`, `CONTRIBUTORS`, `MAINTAINERS`, `.mailmap`) | `WARN` |
| `binary.sqlite_db`, `binary.pg_dump`, `binary.parquet`, `binary.excel`, `binary.archive`, `binary.database_backup` | `binary_dump` | `binary`, `binary.dump` | Magic-bytes binary DB/dump detection (`.sqlite`, `.db`, `.dump`, `.bak`, `.xlsx`, `.parquet`, Redis `.rdb`, `.bson`, LevelDB/RocksDB, pickle, Avro, ORC, Arrow/Feather, HDF5, Java `.hprof`, Windows minidumps, ELF core dumps) | `HARD_BLOCK` |
| `crypto.bip39_mnemonic` | `crypto` | `bip39`, `mnemonic`, `seed` | BIP-39 mnemonic seed phrase (12/15/18/21/24 English words, SHA-256 checksum + anti-FP; single-line formats: space, JSON array, numbered, hyphenated) | `HARD_BLOCK` (18+ words, or 12/15 with context) / `WARN` (12/15 without context) |
| `crypto.btc_wif` | `crypto` | `wif`, `btc` | Bitcoin WIF private key (Base58Check `0x80`, uncompressed 51 / compressed 52, secp256k1 order check) | `HARD_BLOCK` |
| `crypto.bip32_xprv` | `crypto` | `xprv`, `bip32` | BIP-32 extended private key (`xprv`/`yprv`/`zprv`, Base58Check 82 bytes, private key marker) | `HARD_BLOCK` |
| `crypto.btc_address` | `crypto` | `btc` | Bitcoin address (Bech32 v0 / Bech32m v1..=16 `bc1`/`tb1`, or Base58Check P2PKH/P2SH `1`/`3`) | `WARN` (heuristic-verifiable) |
| `crypto.eth_address` | `crypto` | `eth` | Ethereum address (EIP-55 mixed-case `0x` + 40 hex, Keccak-256 checksum) | `WARN` (heuristic-verifiable) |
| `recovery.onepassword_secret_key` | `crypto` | `1password`, `onepassword`, `recovery` | 1Password Secret Key (`A3-` `6-6-5-5-5-5` or `6-11-5-5-5`, 31-char alphabet) | `HARD_BLOCK` |
| `recovery.bitlocker_key` | `crypto` | `bitlocker`, `recovery` | Windows BitLocker 48-digit recovery key (8×6 digits, each `<= 720885` and divisible by 11) | `HARD_BLOCK` |
| `recovery.age_secret_key` | `crypto` | `age`, `recovery` | `age` encryption secret key (`AGE-SECRET-KEY-1...`, Bech32 32-byte key) | `HARD_BLOCK` |
| `recovery.apple_filevault_key` | `crypto` | `filevault`, `recovery` | Apple FileVault / iCloud recovery key (6×4 or 7×4 `[A-Z0-9]`, entropy + context required) | `HARD_BLOCK` (with context) |

> **Known limitations (crypto & recovery rules):** `crypto.bip39_mnemonic` scans single-line phrases (space/tab-separated, JSON arrays, numbered lists, hyphenated, any ASCII casing); multi-line mnemonics formatted as one word per line are not matched. `recovery.apple_filevault_key` requires a context keyword on the same line or immediately preceding line.

## Configuration (`veripii.toml`) & Inline Suppressions (`veripii:allow`)

`veripii` auto-loads `./veripii.toml` if present, or a custom path via `--config <PATH>`. Unknown fields are rejected (`deny_unknown_fields`).

Generate a commented starter `veripii.toml` tailored to your project (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`/`build.gradle`) and validate it anytime:

```bash
veripii config init                 # writes ./veripii.toml (fails with exit 2 if it exists; pass --force to overwrite)
veripii config init --preset gdpr   # initialize veripii.toml with a named preset (pci-dss, gdpr, hipaa, or strict)
veripii config init --stdout        # preview generated TOML without writing a file
veripii config check                # validate veripii.toml, baseline, and run rule self-tests
```

```toml
[scan]
ai_enabled = false
# preset = "gdpr"            # optional: "pci-dss", "gdpr", "hipaa", or "strict"
# ai_model = "/path/to/ner-model-bundle"
ai_threshold = 0.85          # 0.0..=1.0
decode_base64 = false
extract_containers = true    # open archives and office files
ocr = true                   # run offline OCR on images and scanned PDF pages
scan_filenames = true        # scan file, directory, and archive entry names
max_findings_per_file = 100  # findings of one rule listed per file; 0 lists all
warn_exit_code = false
fail_on_inline_allow = false
fail_on_skipped = false
exclude_paths = ["tests/fixtures/**", "docs/*.md"]
# baseline = ".veripii-baseline.json"
# theme = "auto"            # "auto", "dark", or "light" (interactive explorer)

[allowlist]
synthetic_values = ["4111-1111-1111-1111"]

[categories.corp_hr]
display_name = "Corporate HR"
default_severity = "warn"    # "warn" or "block"

[[rules]]
id = "corp.employee_id"
category = "corp_hr"
description = "Internal employee badge ID"
prefilter_literals = ["EMP-"]
pattern = "\\bEMP-[0-9]{6}\\b"
# validator_id = "luhn_pan"  # optional built-in validator ID (mutually exclusive with checksum)
# checksum = "luhn"          # optional checksum template: "luhn", "mod11", "mod97", or "verhoeff"
context_keywords = ["employee"]
base_verdict = "hard_block"  # "hard_block", "context_required", or "uncertain"
positive = ["employee EMP-123456"]
negative = ["EMP-123"]
```

> **Presets & precedence (`CLI > veripii.toml > preset > default`):** If you uncomment `preset = "strict"` in `[scan]` above, any explicit `false` values in `[scan]` (`decode_base64`, `warn_exit_code`, `fail_on_inline_allow`, `fail_on_skipped`) will override `strict`'s defaults—remove or comment out those keys to inherit `strict` behavior. Passing CLI `--only` replaces the rule selection of `scan.preset` from `veripii.toml` for that run (combining CLI `--preset` with CLI `--only` is rejected; use `--exclude` to refine a preset).

| Preset (`--preset` / `scan.preset`) | Included Rules / Categories | Behavioral Defaults |
| :--- | :--- | :--- |
| `pci-dss` | `pci`, `binary_dump` | Standard defaults |
| `gdpr` | `eu`, `uk`, `id.mrz_td3`, `id.mrz_td1`, `pci`, `contact` (incl. `composite.*`), `binary_dump` | Standard defaults |
| `hipaa` | `us`, `pci`, `contact` (incl. `composite.*`), `id.mrz_td3`, `id.mrz_td1`, `binary_dump` | Standard defaults |
| `strict` | All built-in & custom rules | `warn_exit_code = true`, `fail_on_inline_allow = true`, `fail_on_skipped = true`, `decode_base64 = true`, `scan_commit_trailers = true`, `name_email_line = "block"` |

Custom `[[rules]]` can attach a built-in `checksum` template (mutually exclusive with `validator_id`), rejecting all-identical sequences:

* `luhn`: digits-only (length >= 2), standard Luhn (mod 10) check.
* `mod11`: strips spaces/hyphens/zero-width chars and uppercases ASCII (length >= 2); body is ASCII digits and trailing check character is `'0'..'9'` or `'X'` (10). Body digits are weighted right-to-left cycling `2..=7` (`(idx_from_right % 6) + 2`), check character has weight `1`, and `(weighted_sum + check_val) % 11 == 0`.
* `mod97`: strips spaces/hyphens/zero-width chars and uppercases ASCII (length >= 3, ASCII alphanumeric); ISO 7064 Mod 97-10 evaluated left-to-right (`rem = (rem * 10 + digit) % 97`, letters `A..=Z` as `10..=35` via `rem * 100 + val`) requiring `rem == 1`.
* `verhoeff`: digits-only (length >= 2), Verhoeff dihedral group D5 check.

### Configs Used by `veripii audit` and `--blame`

`veripii audit` and `veripii scan git --blame` can read several configs:

* **Effective config:** `--config <PATH>`, or else `./veripii.toml` in the current directory. It controls the scan.
* **Target configs:** every `veripii.toml` from the audited folder up to the root of its Git repository (for a single file, from its folder; for `--blame`, from `--repo`). Only their custom `[[rules]]` are used, and only to mask values in the report: commit authors, and for `audit` also branch names and paths. They add no findings. Folders above the repository root are never searched. Outside a Git repository only the audited folder itself is checked.

Matches of all rule sets are hidden, including overlapping ones. A target config that cannot be read or is invalid stops the command with exit code `2`, even with `--config`, because values that it should hide could otherwise appear in the report.

The scanned project is not trusted, so these cases also stop the command with exit code `2`:

* a target config is not a regular file, or it is a link that leads out of the repository (outside Git: out of the audited folder). Links that stay inside are followed;
* the Git setting `core.worktree` names another working tree than the folder that holds `.git`. Submodules and linked worktrees are not affected.

Errors in a target config give its level, the kind of error and, for TOML errors, the line number, but never quote the file. This also applies to `./veripii.toml` when the current directory is inside the scanned project. For the full message, run `veripii --config <PATH> config check`. A config passed with `--config` is trusted: it may be anywhere, and its errors quote the affected line.

From outside the project, pass its config so that its rules also apply to the scan:

```bash
veripii --config project/veripii.toml audit project/sub --attest
veripii --config project/veripii.toml scan git --repo project --all-history --blame
```

### Path Ignores, Commit Trailers, and Name+Email Lines

By default, `veripii` reduces false-positive blocks in two common developer workflows while still scanning for payment cards, national IDs, phones, and other high-risk data:

* **Built-in metadata file list (`builtin_path_ignores = true`):** disables only `contact.email`, `contact.person_full_name`, and `contact.person_name_field` in files matching (case-insensitively by basename): `package.json`, `composer.json`, `Cargo.toml`, `pyproject.toml`, `setup.py`, `setup.cfg`, `*.gemspec`, `pom.xml`, `pubspec.yaml`, `AUTHORS`, `CONTRIBUTORS`, `MAINTAINERS`, `CODEOWNERS`, `.mailmap`, `LICENSE` (`.md`/`.txt`), `NOTICE` (`.md`/`.txt`), `COPYING` (`.md`/`.txt`), and `CITATION.cff`. If more than 50 distinct emails appear in one of these files (except `AUTHORS`, `CONTRIBUTORS`, `MAINTAINERS`, and `.mailmap`), `veripii` emits a single `WARN` (`composite.bulk_emails`). Disable via `builtin_path_ignores = false` or `--no-path-ignores`.
* **Git commit/tag trailers (`scan_commit_trailers = false`):** skips name/email detection in trailing `Signed-off-by`, `Co-authored-by`, `Reviewed-by`, `Acked-by`, `Tested-by`, and `Reported-by` lines of commit and tag messages. Enable via `scan_commit_trailers = true` or `--scan-commit-trailers`.
* **Name + email on one line (`name_email_line = "block"`):** controls `composite.multi_pii_line` when only name and email appear on a line (`"block"`, `"warn"`, or `"off"`). Overridden by `--name-email-line`.

```toml
# stage0-config-example
[scan]
scan_commit_trailers = false
builtin_path_ignores = true
name_email_line = "warn"     # "block", "warn", or "off"

[[scan.path_ignores]]
paths = ["fixtures/**/*.json", "AUTHORS.local"]
rules = ["contact.email", "contact.person_full_name"]
reason = "synthetic contributor fixtures"
```

### Inline Suppressions (`veripii:allow`)

Suppress a false positive on the **same line** or the **immediately preceding line** (e.g. a comment):

```text
# veripii:allow pci.pan reason="synthetic card in unit test"
let card = "4111111111111111";
```

* `rule_id` is optional: omitting it suppresses any rule on that line; specifying it scopes suppression to that rule only.
* `reason="..."` is optional, truncated to 64 bytes, and automatically scanned/redacted if it accidentally contains PII/PCI.
* Pass `--fail-on-inline-allow` in CI to fail with exit code `1` whenever any `veripii:allow` is present.

### Baseline File (`--baseline`)

When adopting `veripii` on an existing repository, generate a zero-leak baseline of current findings and fail CI only on new leaks:

The baseline file is committed, so each fingerprint is keyed over the matched value: without the key nobody can guess which email or card it stands for.

```bash
# 1. Record existing active findings (stores keyed fingerprints, rule IDs, and paths, never raw PII)
veripii --write-baseline .veripii-baseline.json scan fs .

# 2. Suppress baselined findings on subsequent runs (even if lines shift)
veripii --baseline .veripii-baseline.json scan fs .
```

* You can also configure `baseline = ".veripii-baseline.json"` under `[scan]` in `veripii.toml` (validated by `veripii config check`, and ignored when `--no-baseline` or `--write-baseline` is passed).
* A changed or replaced value is a new finding. A further copy of a baselined value on an identical line can still pass a staged or diff scan.
* **Key:** writing a new baseline uses `VERIPII_FINGERPRINT_KEY` (at least 32 characters) if it is set. Otherwise veripii generates a random key and stores it in `~/.config/veripii/keys/<key id>.key` (`$XDG_CONFIG_HOME`, or `%APPDATA%` on Windows), readable by you only, and finds it there on later runs.
* **CI and other machines:** put the contents of that file in the `VERIPII_FINGERPRINT_KEY` secret, or copy the file. Do not commit it.
* Without the matching key the scan stops with exit code `2`, and an existing baseline is not overwritten; `--no-baseline` scans without one. If the key is lost, delete the baseline file and write it again.
* GitHub Actions does not give secrets to pull requests from forks, so such a run cannot use the baseline.
* Matched findings are reported as `IGNORED` with `suppression_reason = "baseline"` and counted in `baseline_ignored`.
* `veripii hook` and `veripii mcp` intentionally ignore `scan.baseline` so baselined PII/PCI is never exposed to AI coding agents.

## Output Formats

Select the primary output format written to `stdout` via `--format <FORMAT>` (live progress always goes to `stderr`). You can also pass `--report <FORMAT>=<PATH>` repeatedly to write additional formats from the same single scan without changing `stdout`.

| Format | `--format` Value | Description |
| :--- | :--- | :--- |
| **Human** | `human` *(default)* | Colorized terminal report with file, line, rule ID, length, BLAKE3 fingerprint, a terminal heatmap with full paths when space permits, summary, outcome and an optional interactive explorer |
| **JSON Lines** | `jsonl` | Newline-delimited JSON objects (streaming-friendly for log pipelines) |
| **JSON** | `json` | Single structured JSON document containing findings and summary |
| **SARIF** | `sarif` | SARIF 2.1.0 for GitHub Code Scanning / IDE integration (always redacted, even with `--unsafe-unredacted`) |
| **Markdown** | `markdown` *(or `md`)* | Markdown table report suitable for PR comments and documentation |
| **HTML** | `html` | Standalone XSS-escaped HTML report |
| **GitHub** | `github` | GitHub Actions workflow annotations (`::error` / `::warning`, capped at 10 each sorted by severity, always redacted) |
| **GitLab Code Quality** | `gitlab-codequality` | GitLab Code Quality JSON array (`blocker` / `critical` / `minor`, deterministic `veripii/v1`-derived fingerprints, relative `/` paths, always redacted) |

**Heatmap:** in a terminal the `human` report ends with a chart: findings by category (split into `HARD_BLOCK`, `BLOCK` and `WARN`, with the most frequent rules) and a file by category heatmap of the 12 files with the most findings. It counts the same findings the report lists, plus those over `--max-findings-per-file`, and holds no matched values. `SUPPRESSED_BY_AI` findings are not counted, even when `--show-ai-unconfirmed` lists them. `--chart always` adds it to piped output, CI logs and `--report human=PATH`, `--chart never` turns it off.

**Large exports:** a file with personal data on every line (a database export, a log) would list millions of findings. At most 100 findings of one rule and verdict are listed per file (`--max-findings-per-file`, `max_findings_per_file` in `veripii.toml`, `0` lists all). The rest are still counted in the summary and the exit code, and the report says how many were left out: a `Not listed` block in `human`, Markdown and HTML, `omitted_findings` and `omitted` (file, rule, verdict, count) in the JSON and JSON Lines summary, `omittedFindings` and `omitted` in the SARIF run properties. SARIF also keeps at most 25,000 results, the most severe first (`omittedResults`), the limit of GitHub code scanning. The Claude Code, Codex and Cursor hooks and the MCP server are not limited: they hide every line with a finding.

> **Notes on `--report` and filenames:**
> - `--report` rejects symlink targets (neither the symlink nor its target is replaced or deleted) and rejects duplicate destinations resolved by file identity (including case-insensitive aliases and hardlinks or symlinks).
> - A completed scan keeps its reports when skipped files alone cause exit code `2` under `--fail-on-skipped` or the `strict` preset.
> - After CLI argument parsing, any error exiting with code `2` removes stale pre-existing files at valid, non-duplicate `--report` destinations while leaving invalid destinations (directories, symlinks, duplicates, or unwritable paths) untouched.
> - Consistent with all existing formats, PII embedded in filenames themselves is not redacted, while control characters and format markup are escaped.

## Interactive explorer

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/explorer.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/explorer-light.png">
  <img alt="veripii interactive explorer listing files by severity" src="site/img/explorer.png" width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/explorer-details.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/explorer-details-light.png">
  <img alt="veripii explorer details with masked findings and the Context Preview panel" src="site/img/explorer-details.png" width="800">
</picture>

After a local human-format scan of files, Git history or an image, the explorer opens when active findings remain and stdin, stdout and stderr are terminals. CI, stdin scans, hooks, baseline generation and machine-readable output skip automatic review. Use `--no-interactive` for a single run or set `interactive = false` under `[scan]`. Use `--interactive` to force review on eligible scans, including scripted input such as `printf 'enter back q\n' | veripii --interactive scan fs .`.

Use the arrow keys (`PgUp`/`PgDn`/`Home`/`End`) to select a file, `/` to filter, `s` to sort, `t` to toggle the Dark/Light color theme, `o` to safely open the selected local file in the OS (macOS: `open -t` for text/scripts, a safe image/PDF/`docx`/`xlsx`/`pptx` allowlist or `open -R` for other binary files; Linux: `xdg-open` only for a safe allowlist with `DISPLAY`/`WAYLAND_DISPLAY`, refusing scripts and `+x` files; Windows: `notepad.exe` for text, `explorer.exe /select` for binary files; for a PDF page or an archive entry it opens the PDF or archive itself; always refusing symlinks and Git sources), `r` to redact a text file (with a live dry-run diff confirmation) or destructively redact a standalone PNG/JPEG/WebP image (`REDACTED BY VERIPII` pixel overwrite + metadata stripping), `p` to pseudonymize a text file with a live diff preview (using a consistent per-session key or `VERIPII_FINGERPRINT_KEY`), and Enter (or `→`) to inspect findings by category. On the details screen (when terminal height is at least 18 rows), a compact **Context Preview** panel shows the surrounding lines (or image format/dimensions/hint for PNG/JPEG/WebP) with detected PII spans masked by default (`<rule_id:len>`) and ANSI escapes sanitized. `↑`/`↓` (`PgUp`/`PgDn`/`Home`/`End`) moves the item cursor across individual findings: press `b` to ignore only the selected finding in this file (baseline), `a` to allow its value everywhere in all current and future files via a zero-leak keyed BLAKE3 hash in global `allowlist.value_hashes` + `allowlist.key_id` (`u` undoes it), or `r` to redact only that finding (or the whole image) with a live diff preview. Use `B` to baseline all remaining findings in the file, `R` to redact the whole file (or image), `p` to pseudonymize the file, `-` to exclude the file globally (`u` to undo), and `d` to delete the file. Text diff previews and context previews mask raw PII by default (`Zero-Leak`); pressing `v` toggles raw value visibility on stderr for the local terminal (always sanitized against control/ANSI sequences). Confirmation prompts accept only `y` (never `Enter`) and verify that the file has not changed since preview (TOCTOU guard checking size, `mtime`, and BLAKE3 content hash for files up to 2 MiB; size and `mtime` only above 2 MiB) before writing atomically; `n`, `Esc`, or `Enter` cancels without modifying disk. Press Esc to go back or `q` to quit. If the global config file is missing or disabled, `-` and `a` leave findings active and write nothing. Deletion, pseudonymization, and in-place redaction are available only for local files (and standalone PNG/JPEG/WebP images for `r`/`R`). Git scans, including staged changes, and archive entries leave the working tree and index untouched. The default baseline file is `.veripii-baseline.json`. To reuse it, pass `--baseline .veripii-baseline.json` or set `baseline = ".veripii-baseline.json"` under `[scan]` in `veripii.toml`. Applied changes persist after quitting. The exit code reflects remaining findings and scan errors.

The interactive theme defaults to `auto` (detecting light backgrounds via `COLORFGBG`, otherwise dark) and can be configured with `scan.theme = "auto" | "dark" | "light"` or `VERIPII_THEME=light|dark|auto` (or toggled live with `t`). `--color never` and `NO_COLOR=1` disable all ANSI styling.

### Global configuration

Scan settings load from `~/.config/veripii/config.toml` by default. An absolute `XDG_CONFIG_HOME` takes precedence over the default config directory, followed on Windows by `APPDATA`. Set `VERIPII_GLOBAL_CONFIG` to choose a specific file. Project settings override global scalars and categories. Exclusions, path ignores and synthetic allowlists combine without duplicates. Project rules override global rules with the same ID. Repeated rule IDs within either file are errors. Run `veripii doctor` to inspect the global file. Use `--no-global-config` or `VERIPII_NO_GLOBAL_CONFIG=1` to skip reading it.

The `[Config]` line includes `global_config=PATH` when the user file applies. CI environments, agent and Git hooks, `scan ci`, `scan git --mode staged` and stdin scans ignore the user file. The GitHub Action also passes `--no-global-config` when the binary supports it.

## Interactive triage

Run `veripii triage [PATH]` to review active findings in a file or directory. The default path is the current directory. Press `?` for help, `s` to skip a finding, or `q` to quit. Quitting keeps changes already applied.

* `b` adds the finding to the baseline. Use `--baseline-out` to choose the JSON file (even with `--no-baseline`, `b` still updates the target baseline file).
* `i` adds a path ignore for the rule to the configuration selected by `--config-out`. This can suppress future findings for that rule on the same path.
* `a` inserts a `veripii:allow` comment in the source file.
* `r` redacts the entire text file in place. Review the diff before committing.

By default, triage hides source lines. With `--unsafe-unredacted`, previews and surrounding text can expose sensitive values, including those outside the selected rules.

## Redacting Text & Files

Use `veripii redact` to scrub detected PII/PCI from UTF-8 text files or stdin streams:

```bash
# Redact stdin and write to stdout (summary goes to stderr)
cat logs.txt | veripii redact > logs.redacted.txt

# Redact a file to another file with a custom placeholder
veripii redact notes.txt -o notes.redacted.txt --placeholder "[REDACTED]"

# Redact a file atomically in place (rejects symlinks, directories, and '-')
veripii redact --in-place notes.txt

# Redact with consistent, format-safe pseudonyms (preserves JSON/CSV string fields and record links;
# set VERIPII_FINGERPRINT_KEY to keep tokens stable across separate runs; unquoted JSON numeric
# literals are quoted as strings, while SQL/log unquoted tokens stay bare)
veripii redact --mode pseudonymize export.csv -o export.pseudonymized.csv

# Redact only BLOCK / HARD_BLOCK findings (leaving WARN findings untouched)
veripii redact --block-only --only email,card export.csv -o export.clean.csv
```

If an input file path matches `exclude_paths` in `veripii.toml`, `veripii redact` fails closed with exit code `2` instead of outputting raw content.

### Destructive Image Redaction (`veripii redact-image`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/redact-image.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/redact-image-light.png">
  <img alt="veripii pseudonymizing a CSV file and blacking out values in a synthetic invoice image" src="site/img/redact-image.png" width="800">
</picture>

For **PNG**, **JPEG**, and **WebP** images, `veripii redact-image` performs **irreversible pixel redaction** (no blur, pixelation, or reversible overlays) and **strips all metadata** (EXIF, embedded thumbnails, XMP, IPTC, JPEG `COM`, PNG `tEXt`/`zTXt`/`iTXt`/`eXIf`, WebP `EXIF`/`XMP`):

```bash
# Redact an image to a new file with the default label ("REDACTED BY VERIPII")
veripii redact-image screenshot.png --out screenshot.redacted.png

# Redact in place atomically (refuses symlinks) with a custom label and fill color
veripii redact-image photo.jpg --in-place --label "TOP SECRET" --fill "#111111"

# Passing a PNG/JPEG/WebP file with -o or --in-place to `veripii redact` dispatches here automatically
veripii redact screenshot.png -o screenshot.redacted.png
```

Requires a local offline OCR backend (`tesseract` or macOS Apple Vision); if OCR is unavailable, returns an invalid bounding box, or PII remains after up to two verification passes (the second with +50% padding), the command fails closed with exit code `2` without overwriting the source file. Animated images (APNG and animated WebP) are rejected with exit code `2`, RGB channels under fully transparent pixels (`alpha == 0`) are zeroed, and decoded pixel buffers are zeroized on drop. Because OCR can miss stylized, low-contrast, or handwritten text, always visually inspect the output when `veripii redact-image` warns that `0` regions were redacted.

### Clipboard Guard (`veripii clip`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/clip-watch.png">
  <source media="(prefers-color-scheme: light)" srcset="site/img/clip-watch-light.png">
  <img alt="veripii clipboard guard with a masked diff, and the folder watcher reporting new files" src="site/img/clip-watch.png" width="800">
</picture>

`veripii clip` inspects the system clipboard offline and never leaves raw PII/PCI in stdout, stderr, JSON output, or on disk. It uses OS utilities (`pbpaste`/`pbcopy` on macOS, `wl-paste`/`wl-copy` with `xclip`/`xsel` fallback on Linux, PowerShell stdin pipe on Windows) with a 5 s timeout and a 10 MiB payload limit. There is **no hidden background daemon** — bind it to your own hotkey or run it manually:

```bash
veripii clip                  # interactive TTY prompt: [r] redact, [p] pseudonymize, [c] clear, [k] keep (RAM-only [u] undo)
veripii clip --dry-run        # show summary and zero-leak masked diff without changing the clipboard
veripii clip --redact         # immediately replace PII/PCI with [veripii:<rule_id>] markers
veripii clip --pseudonymize   # replace PII/PCI with consistent format-safe pseudonyms
veripii clip --clear          # clear the clipboard only if PII/PCI is detected
veripii clip --block-only     # consider and redact only BLOCK / HARD_BLOCK findings
veripii clip --name data.csv  # extension hint for table/format rules
veripii clip --json           # machine-readable JSON (verdict, action, findings_count, rules; never raw values)
```

Original clipboard contents are kept strictly in `Zeroizing<String>` RAM during the interactive `[u]` undo prompt and wiped on exit. In interactive mode, `veripii clip` re-reads the clipboard before applying changes or undo; if it changed externally, the write is cancelled with exit code `1` so newer clipboard content is never overwritten. In non-TTY mode without an explicit action flag, the clipboard is never modified (exit `0` clean, `1` findings or concurrent change, `2` error/oversized).

### Folder Watch (`veripii watch`)

`veripii watch` is a **strictly read-only** polling watcher that alerts on new or modified files containing PII/PCI after a two-tick stabilization delay (so in-flight downloads are not scanned prematurely):

```bash
veripii watch ~/Downloads ~/Desktop
veripii watch ./drop --interval 5 --jsonl
veripii watch ./drop --scan-existing --notify
veripii watch ./drop --no-recursive --max-events 10 --duration 60
```

By default, existing files at startup are snapshotted without alerting (pass `--scan-existing` to scan them immediately). File reading reuses `FsSource` with the same size limits as `veripii scan fs`: regular text/UTF-16 files are streamed in 10 MiB chunks and containers (ZIP, Office, SQLite, PDF, etc.) are opened up to 512 MiB. Archives and databases are judged by their contents and stay silent when nothing sensitive is inside; only `binary.pg_dump` and `binary.database_backup` alert on their own. All displayed paths (stdout, `--jsonl`, warnings, and `--notify`) mask PII inside filenames and parent directories as `[REDACTED]` (even when `exclude_paths` or `path_ignores` match). In `--jsonl` mode, `veripii watch` emits one JSON event per file with findings (`"event":"finding"`) or unverified/skipped file (`"event":"skipped"`). Temporary download/editor files (`.crdownload`, `.part`, `.download`, `.tmp`, `.partial`, `.swp`, `.swx`, `*~`), `.git/`, symlinks, special files, and `exclude_paths` from `veripii.toml` are skipped. Optional desktop notifications (`--notify`, off by default) contain only the sanitized, masked filename (control and Unicode bidi chars stripped, max 80 chars), verdict, findings count, and up to 3 rule IDs, passed strictly via `argv` after `--` (`osascript` `on run argv` on macOS, `notify-send --` with Pango escaping on Linux) with a 3 s timeout.

## CLI Reference (`--help`)

> Keep this section synchronized with the output of `veripii --help`, `veripii audit --help`, `veripii triage --help`, `veripii clip --help`, `veripii watch --help`, `veripii redact --help`, `veripii redact-image --help`, `veripii scan --help`, `veripii scan git --help`, `veripii scan image --help`, `veripii scan pre-push --help`, `veripii scan pre-receive --help`, `veripii config --help`, `veripii config init --help`, `veripii doctor --help`, `veripii hook --help`, `veripii hook install --help`, `veripii mcp --help`, `veripii mcp install --help`, `veripii models --help`, and `veripii rules list`, plus `veripii scan image --help` of the `veripii-net` build (`--features net`) (see [AGENTS.md](AGENTS.md)).

<details>
<summary><code>veripii --help</code></summary>

```text
Autonomous offline PII/PCI scanner for Git & CI/CD

Usage: veripii [OPTIONS] [COMMAND]

Commands:
  scan          Scan a specific source (fs, git, image, stdin, ci, or '-' for stdin)
  rules         List or verify built-in and custom rules
  config        Initialize or validate veripii.toml configuration and run rule self-tests
  models        Inspect AI verifier metadata, external model bundles, or verify/pack external payloads
  hook          Hook for AI coding agents: keep personal data away from the model
  mcp           MCP server over stdio: tools for AI agents to check text, files and diffs
  redact        Redact PII/PCI in a text file, stdin stream, or PNG/JPEG/WebP image
  redact-image  Destructively redact PII/PCI in an image (PNG, JPEG, WebP) and strip all metadata
  triage        Interactively review findings: add to baseline, path_ignores, inline veripii:allow, or redact
  clip          Inspect and optionally redact or clear PII/PCI in the system clipboard (RAM-only undo)
  watch         Watch directories (read-only) for new or modified files containing PII/PCI
  completions   Generate shell autocompletion script for fish, zsh, bash, elvish, or powershell
  doctor        Check local environment, configuration, Git, OCR, and AI agent integrations
  audit         Run a compliance scan and generate deterministic, zero-leak audit attestation evidence
  help          Print this message or the help of the given subcommand(s)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
  -V, --version
          Print version

Exit codes:
  0  Clean (or only WARN findings when --warn-exit-code is not set)
  1  HARD_BLOCK or BLOCK findings present (or veripii:allow with --fail-on-inline-allow)
  2  Configuration, git (e.g. shallow clone), or runtime error
  3  WARN findings present when --warn-exit-code is enabled (e.g. GitLab allow_failure)

Examples:
  cat export.csv | veripii --format sarif > report.sarif
  veripii scan fs ./src
  veripii --only email,phone scan fs ./src
  veripii scan git --base origin/main --head HEAD
  veripii --ai --warn-exit-code scan ci
```

</details>

<details>
<summary><code>veripii triage --help</code></summary>

```text
Interactively review findings: add to baseline, path_ignores, inline veripii:allow, or redact

Usage: veripii triage [OPTIONS] [PATH]

Arguments:
  [PATH]  Path to file or directory to scan and triage [default: .]

Options:
      --baseline-out <PATH>
          Baseline JSON file to read and update when choosing [b]aseline (default: --baseline, scan.baseline in veripii.toml, or .veripii-baseline.json)
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --config-out <PATH>
          Config file to update when choosing [i]gnore (default: --config or ./veripii.toml)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii clip --help</code></summary>

```text
Inspect and optionally redact or clear PII/PCI in the system clipboard (RAM-only undo)

Usage: veripii clip [OPTIONS]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --redact
          Replace PII/PCI in the clipboard with [veripii:<rule_id>] markers
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --pseudonymize
          Replace PII/PCI in the clipboard with consistent, format-safe pseudonyms
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --clear
          Clear the clipboard if PII/PCI findings are detected (leaves clean clipboards untouched)
      --dry-run
          Show findings summary and zero-leak masked diff without modifying the clipboard
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --block-only
          Only consider and redact BLOCK and HARD_BLOCK findings
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --name <FILENAME>
          Virtual filename/extension hint for table and format rules (e.g. export.csv, payload.json) [default: clipboard.txt]
      --json
          Output machine-readable JSON summary (verdict, action, findings_count, rules; never raw values)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii watch --help</code></summary>

```text
Watch directories (read-only) for new or modified files containing PII/PCI

Usage: veripii watch [OPTIONS] [PATH]...

Arguments:
  [PATH]...  Directories or files to watch (default: current directory) [default: .]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --interval <SECS>
          Polling interval in seconds (1..=3600) [default: 2]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --scan-existing
          Also scan already existing files at startup (default: alert only on new or modified files)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --no-recursive
          Watch only the top level of each directory
      --max-depth <N>
          Maximum directory traversal depth
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --notify
          Send zero-leak desktop notifications on findings (disabled by default)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --jsonl
          Emit one JSON event per file with findings (never raw PII values)
      --max-events <N>
          Stop automatically after N processed scan events
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --duration <SECS>
          Stop automatically after SECS seconds
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan --help</code></summary>

```text
Scan a specific source (fs, git, image, stdin, ci, or '-' for stdin)

Usage: veripii scan [OPTIONS] [TARGET] [COMMAND]

Commands:
  fs           Scan local filesystem directory or file (.gitignore aware)
  git          Scan Git diff / commit range or full history
  image        Scan a container image: every layer, files deleted or replaced by later layers, and the image settings
  stdin        Scan data piped via stdin
  pre-push     Git pre-push hook: scan the commits and tags that are about to be pushed
  pre-receive  Git pre-receive hook: scan incoming commits and tags on a Git server
  ci           Auto-detect GitHub Actions / GitLab CI PR/MR range
  help         Print this message or the help of the given subcommand(s)

Arguments:
  [TARGET]  Shorthand target (e.g. '-' for stdin or path for fs)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan git --help</code></summary>

```text
Scan Git diff / commit range or full history

Usage: veripii scan git [OPTIONS]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --repo <REPO>
          Path to the Git repository [default: .]
      --base <BASE>
          Base Git revision/commit (default: HEAD~1)
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --head <HEAD>
          Head Git revision/commit (default: HEAD)
      --mode <MODE>
          Git diff scanning mode (commits, net-diff, or staged; default: commits) [possible values: commits, net-diff, staged]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --all-history
          Scan all reachable commits and blobs across full Git history
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --include-stashes
          Also scan `git stash` entries (requires --all-history)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --scan-authors
          Also scan commit author/committer names and emails (requires --all-history)
      --blame
          Attribute each finding to its introducing commit/author/date, HEAD presence, and safe remediation guidance
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan image --help</code></summary>

```text
Scan a container image: every layer, files deleted or replaced by later layers, and the image settings

Usage: veripii scan image [OPTIONS] [REFERENCE]

Arguments:
  [REFERENCE]  Image in a registry (needs the veripii-net build; save it with `docker save` and use --input instead)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --input <PATH>
          Image file from `docker save`/`podman save`, or an OCI image layout (tar or folder)
      --base-image <PATH>
          Image this one is built on: its layers are not scanned (repeatable)
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --platform <PLATFORM>
          Platform to read from a multi-platform image, as os/arch[/variant] (default: the first)
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan image --help</code> (veripii-net build)</summary>

```text
Scan a container image: every layer, files deleted or replaced by later layers, and the image settings

Usage: veripii scan image [OPTIONS] [REFERENCE]

Arguments:
  [REFERENCE]  Image in a registry, e.g. ghcr.io/org/app:1.2 or alpine@sha256:... (credentials: docker login, GITHUB_TOKEN for ghcr.io, CI_REGISTRY_USER/CI_REGISTRY_PASSWORD for GitLab)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --input <PATH>
          Image file from `docker save`/`podman save`, or an OCI image layout (tar or folder)
      --base-image <PATH|REFERENCE>
          Image this one is built on, saved to a file or in a registry: its layers are neither downloaded nor scanned (repeatable)
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --platform <PLATFORM>
          Platform to read from a multi-platform image, as os/arch[/variant] (default: the first)
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan pre-push --help</code></summary>

```text
Git pre-push hook: scan the commits and tags that are about to be pushed

Usage: veripii scan pre-push [OPTIONS] [REMOTE] [URL]

Arguments:
  [REMOTE]  Remote name passed by Git to the hook
  [URL]     Remote URL passed by Git to the hook

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --repo <REPO>
          Path to the Git repository [default: .]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --timeout <SECONDS>
          Give up after this many seconds (rejects the push unless --fail-open)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --fail-open
          Let the push through on errors or timeout (findings still reject it)
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii scan pre-receive --help</code></summary>

```text
Git pre-receive hook: scan incoming commits and tags on a Git server

Usage: veripii scan pre-receive [OPTIONS]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --repo <REPO>
          Path to the Git repository [default: .]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --timeout <SECONDS>
          Give up after this many seconds (rejects the push unless --fail-open)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --fail-open
          Let the push through on errors or timeout (findings still reject it)
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii hook --help</code></summary>

```text
Hook for AI coding agents: keep personal data away from the model

Usage: veripii hook [OPTIONS] --agent <AGENT>
       veripii hook [OPTIONS] <COMMAND>

Commands:
  install  Show the settings changes, ask, then add the hooks
  help     Print this message or the help of the given subcommand(s)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --agent <AGENT>
          Agent that sends the hook event on stdin [possible values: claude, codex, cursor]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii hook install --help</code></summary>

```text
Show the settings changes, ask, then add the hooks

Usage: veripii hook install [OPTIONS] --agent <AGENT>

Options:
      --agent <AGENT>
          Agent to set up [possible values: claude, codex, cursor]
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --scope <SCOPE>
          Where to add the hooks: this project or your user settings [default: project] [possible values: project, user]
      --absolute-path
          Write the full path of this binary instead of `veripii`, for agents that do not see your shell's PATH (Claude Code lets every action through when it cannot find the command)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --yes
          Apply without asking
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii models --help</code></summary>

```text
Inspect AI verifier metadata, external model bundles, or verify/pack external payloads

Usage: veripii models [OPTIONS] <COMMAND>

Commands:
  info    Print active AI verifier metadata, payload status, and SHA-256
  verify  Verify external payload file against expected SHA-256
  pack    [EXPERIMENTAL] Append an external payload + SHA-256 trailer to a binary (not loaded by the heuristic verifier at runtime)
  help    Print this message or the help of the given subcommand(s)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii mcp --help</code></summary>

```text
MCP server over stdio: tools for AI agents to check text, files and diffs

Usage: veripii mcp [OPTIONS] [COMMAND]

Commands:
  install  Show the configuration changes, ask, then add the MCP server to a client
  help     Print this message or the help of the given subcommand(s)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --root <DIR>...
          Folders whose files may be checked (one or more; repeatable). The first one's veripii.toml is used. Default: the current folder
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii mcp install --help</code></summary>

```text
Show the configuration changes, ask, then add the MCP server to a client

Usage: veripii mcp install [OPTIONS] --client <CLIENT>

Options:
      --client <CLIENT>
          Client to set up [possible values: claude-desktop, cursor, codex]
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --scope <SCOPE>
          Where to add the server: this project or your user settings (Claude Desktop has only user settings). Default: project, user for Claude Desktop [possible values: project, user]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --root <DIR>
          Folders whose files may be checked (repeatable; required for Claude Desktop, which starts servers in the root of the disk)
      --quiet
          Suppress live progress output on stderr
      --yes
          Apply without asking
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii redact --help</code></summary>

```text
Redact PII/PCI in a text file, stdin stream, or PNG/JPEG/WebP image

Usage: veripii redact [OPTIONS] [PATH]

Arguments:
  [PATH]  File to redact (omit or pass '-' to read from stdin)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
  -o, --output <PATH>
          Write redacted output to PATH instead of stdout
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --in-place
          Modify the input file in place (requires PATH; cannot be used with stdin or '-')
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --placeholder <TEXT>
          Custom placeholder text for redacted values (default: [veripii:<rule_id>])
      --mode <MODE>
          Redaction mode: static markers ([veripii:<rule_id>]) or consistent, format-safe pseudonyms [default: marker] [possible values: marker, pseudonymize]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --block-only
          Only redact BLOCK and HARD_BLOCK findings, leaving WARN findings untouched
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii redact-image --help</code></summary>

```text
Destructively redact PII/PCI in an image (PNG, JPEG, WebP) and strip all metadata

Usage: veripii redact-image [OPTIONS] <--out <PATH>|--in-place> <FILE>

Arguments:
  <FILE>  Image file to redact (PNG, JPEG, or WebP)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
  -o, --out <PATH>
          Write the redacted image to PATH
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
  -i, --in-place
          Overwrite the input image atomically in place (refuses symlinks)
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --label <TEXT>
          Label drawn inside each solid redaction box (clipped to box bounds) [default: "REDACTED BY VERIPII"]
      --fill <HEX>
          Solid fill color for redaction boxes as #RRGGBB [default: #000000]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --block-only
          Only redact BLOCK and HARD_BLOCK findings, leaving WARN findings untouched
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii config --help</code></summary>

```text
Initialize or validate veripii.toml configuration and run rule self-tests

Usage: veripii config [OPTIONS] <COMMAND>

Commands:
  init   Generate a commented veripii.toml tailored to the current project
  check  Load config, compile custom + built-in rules, and run self-tests
  help   Print this message or the help of the given subcommand(s)

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii config init --help</code></summary>

```text
Generate a commented veripii.toml tailored to the current project

Usage: veripii config init [OPTIONS]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
  -o, --output <PATH>
          Output path [default: veripii.toml]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --force
          Overwrite an existing configuration file
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --stdout
          Print generated configuration to stdout instead of writing a file
      --preset <PRESET>
          Initialize veripii.toml with a named scan preset (pci-dss, gdpr, hipaa, or strict) [possible values: pci-dss, gdpr, hipaa, strict]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii doctor --help</code></summary>

```text
Check local environment, configuration, Git, OCR, and AI agent integrations

Usage: veripii doctor [OPTIONS]

Options:
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --json
          Output diagnostics as JSON
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --preset <PRESET>
          Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset [possible values: pci-dss, gdpr, hipaa, strict]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii audit --help</code></summary>

```text
Run a compliance scan and generate deterministic, zero-leak audit attestation evidence

Usage: veripii audit [OPTIONS] [PATH]

Arguments:
  [PATH]  Target directory, file, or Git repository to audit (default: current directory) [default: .]

Options:
      --attest
          Emit deterministic compliance attestation bundle (JSON + optional Markdown + SHA-256 digest & signing instructions)
      --format <FORMAT>
          Output report format written to stdout (progress always goes to stderr) [default: human] [possible values: human, jsonl, json, sarif, markdown, html, github, gitlab-codequality]
      --color <COLOR>
          Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set) [default: auto] [possible values: auto, always, never]
      --preset <PRESET>
          Compliance preset to evaluate (pci-dss, gdpr, hipaa, or strict; defaults to global --preset if set) [possible values: pci-dss, gdpr, hipaa, strict]
      --chart <CHART>
          Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal) [default: auto] [possible values: auto, always, never]
      --git-history
          Audit full Git history (--all-history) with attribution instead of filesystem only
      --out-json <PATH>
          Write deterministic JSON attestation to PATH (default: stdout when --attest is set and no output flags given)
      --quiet
          Suppress live progress output on stderr
      --ai
          Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
      --out-md <PATH>
          Write human-readable Markdown compliance report to PATH
      --ai-model <PATH>
          Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
      --out-dir <DIR>
          Write attestation.json, attestation.md, and attestation.sha256 into DIR
      --no-ai
          Force-disable AI verification even if enabled in veripii.toml or via --ai-model
      --timestamp <ISO8601>
          Fixed UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ) for reproducible attestation digests
      --warn-exit-code
          Exit with code 3 instead of 0 when WARN findings remain
      --fail-on-inline-allow
          Exit with code 1 if any inline `veripii:allow` suppression is used
      --unsafe-unredacted
          LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
      --report <FORMAT=PATH>
          Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
      --decode-base64
          Decode Base64 tokens (recursion depth = 1) and scan decoded text
      --config <PATH>
          Path to TOML config file (auto-loads ./veripii.toml if present)
      --max-ai-calls <N>
          Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts) [default: 500]
      --ai-threshold <FLOAT>
          Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
      --only <LIST>
          Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
      --exclude <LIST>
          Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
      --show-ai-unconfirmed
          Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
      --fail-on-skipped
          Exit with code 2 if any files were skipped (e.g. non-text binary files)
      --scan-commit-trailers
          Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
      --no-path-ignores
          Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
      --name-email-line <NAME_EMAIL_LINE>
          Verdict for name + email on the same line when no other PII is present (block, warn, or off) [possible values: block, warn, off]
      --max-findings-per-file <N>
          Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
      --no-ocr
          Disable offline OCR on images and scanned PDF pages
      --no-scan-filenames
          Disable PII/PCI scanning of file and directory names
      --baseline <PATH>
          Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
      --write-baseline <PATH>
          Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
      --no-baseline
          Ignore scan.baseline configured in veripii.toml for this run
      --interactive
          Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
      --no-interactive
          Disable the interactive post-scan explorer on TTY
      --no-global-config
          Disable reading the user's global config file (~/.config/veripii/config.toml)
  -h, --help
          Print help
```

</details>

<details>
<summary><code>veripii rules list</code></summary>

```text
Presets (--preset):
  pci-dss        Payment card & bank account identifiers (PCI + binary dumps)
  gdpr           EU/UK personal data, MRZ, PCI, contact/composite, and binary dumps
  hipaa          US healthcare & Safe Harbor identifiers (US, PCI, contact, MRZ, binary dumps)
  strict         All rules + strict defaults (warn_exit_code, fail_on_inline_allow, fail_on_skipped, decode_base64, trailers, name_email_line=block)

Categories:
  pci            PCI / Payment
  national_id    National IDs (Global)
  contact        Contacts & Personal Fields
  binary_dump    Binary Dumps & Databases
  crypto         Crypto & Recovery Keys

Short aliases (--only):
  Regions (--only/--exclude): us, eu, uk, br, cis/ru, ca, in, au, sg, jp, apac
  Aliases: email, phone, name, full_name/person_name, imei, imsi, mac, ip, gps/geo, dob, address, security_qa/maiden_name, gdpr_special/health, phi/medical, vin, card/pan, track/track1/track2, iban, swift/bic, cvv, pin/banking_pin, aba, ssn, itin, npi, mbi/medicare, dea, nir, siren/siret, cf, piva, steuer, rvnr, kvnr, pesel, bsn, btw, nino, dni/nie, nuss/naf, personnummer, mrz/passport, ehic, snils, inn, oms/enp, rnokpp, iin, sin, cpf, cns, cnh, pis/pasep/nit, cnpj, titulo, aadhaar, ahv/avs, nhs, dvla, utr, chi, uk_vat, recovery, bip39/mnemonic/seed, wif, xprv/bip32, btc, eth, 1password, bitlocker, age, filevault, composite, binary

Rules:
  pci.pan                    [pci] Payment card Primary Account Number (PAN) validated with Luhn
  pci.iban                   [pci] International Bank Account Number (IBAN) validated with ISO 7064 mod 97
  pci.swift_bic              [pci] SWIFT / BIC bank identifier code (ISO 9362, context required)
  pci.cvv                    [pci] Card verification value (CVV/CVC) with explicit context
  pci.us_aba                 [pci] US ABA Routing Transit Number (context required)
  pci.track1                 [pci] Payment card Track 1 magnetic stripe data (ISO/IEC 7813)
  pci.track2                 [pci] Payment card Track 2 magnetic stripe data (ISO/IEC 7813)
  pci.banking_pin            [pci] Banking / card PIN with explicit context
  us.ssn_dashed              [national_id] US Social Security Number (dashed)
  us.ssn_plain               [national_id] US SSN without dashes (context required)
  us.itin                    [national_id] US Individual Taxpayer Identification Number (ITIN)
  eu.fr_nir                  [national_id] French NIR / INSEE number (mod 97)
  eu.it_cf                   [national_id] Italian Codice Fiscale
  eu.de_steuer_id            [national_id] German Steuer-IdNr (context required)
  eu.de_rvnr                 [national_id] German Rentenversicherungsnummer (RVNR, context required)
  eu.pl_pesel                [national_id] Polish PESEL (context required)
  eu.nl_bsn                  [national_id] Dutch BSN (context required)
  eu.uk_nino                 [national_id] UK National Insurance Number (NINO)
  eu.es_dni_nie              [national_id] Spanish DNI / NIE / NIF (K/L/M)
  eu.se_personnummer         [national_id] Swedish Personnummer (Luhn)
  id.mrz_td3                 [national_id] ICAO 9303 TD3 passport machine-readable zone (line 2)
  ru.snils                   [national_id] Russian SNILS (mod 101, context required)
  ru.inn                     [national_id] Russian individual INN (12 digits, context required)
  ru.oms                     [national_id] Russian OMS medical insurance policy (16-digit ENP with checksum)
  ua.rnokpp                  [national_id] Ukrainian RNOKPP / IPN (10 digits, context required)
  kz.iin                     [national_id] Kazakhstan IIN (12 digits, context required)
  ca.sin                     [national_id] Canadian Social Insurance Number (Luhn, context required)
  br.cpf                     [national_id] Brazilian CPF (mod 11, context required)
  in.aadhaar                 [national_id] Indian Aadhaar (Verhoeff, context required)
  au.tfn                     [national_id] Australian Tax File Number (TFN, mod 11, context required)
  au.medicare                [national_id] Australian Medicare card number (mod 10, context required)
  in.pan                     [national_id] Indian Permanent Account Number (PAN, context required)
  sg.nric                    [national_id] Singapore NRIC / FIN (mod 11, context required)
  jp.my_number               [national_id] Japanese My Number / Individual Number (mod 11, context required)
  eu.ch_ahv                  [national_id] Swiss AHV / AVS number (756.XXXX.XXXX.XX, EAN-13)
  uk.nhs                     [national_id] UK NHS / NI H&C number (mod 11, context required)
  eu.ehic                    [national_id] European Health Insurance Card (EHIC, ISO 7812 Luhn)
  id.mrz_td1                 [national_id] ICAO 9303 TD1 ID card machine-readable zone (line 2)
  eu.de_kvnr                 [national_id] German Krankenversichertennummer (KVNR / eGK, context required)
  eu.es_nuss                 [national_id] Spanish Social Security Number (NUSS / NAF, context required)
  eu.nl_btw                  [national_id] Dutch BTW-identificatienummer (mod 97)
  eu.it_piva                 [national_id] Italian Partita IVA (Luhn, context required)
  eu.fr_siren                [national_id] French SIREN / SIRET (Luhn, context required)
  uk.driving_licence         [national_id] UK DVLA driving licence number (context required)
  uk.utr                     [national_id] UK HMRC Unique Taxpayer Reference (mod 11, context required)
  uk.chi                     [national_id] UK Scotland CHI number (mod 11, context required)
  us.npi                     [national_id] US National Provider Identifier (NPI, Luhn 80840, context required)
  us.mbi                     [national_id] US Medicare Beneficiary Identifier (MBI, context required)
  us.dea                     [national_id] US DEA registration number (checksum, context required)
  br.cns                     [national_id] Brazilian Cartao Nacional de Saude (CNS, mod 11, context required)
  br.cnh                     [national_id] Brazilian Driver Licence (CNH, mod 11, context required)
  br.pis                     [national_id] Brazilian PIS / PASEP / NIT (mod 11, context required)
  br.cnpj                    [national_id] Brazilian CNPJ (mod 11, context required)
  br.titulo_eleitor          [national_id] Brazilian Titulo de Eleitor (mod 11, context required)
  uk.vat                     [national_id] UK VAT registration number (GB + mod 97)
  contact.email              [contact] Email address (uncertain without AI verification)
  contact.phone_e164         [contact] International phone number (E.164)
  contact.person_name_field  [contact] Structured personal name / cardholder / FIO field
  contact.imei               [contact] Mobile device IMEI (Luhn, context required)
  contact.vin                [contact] Vehicle Identification Number (VIN, ISO 3779, context required)
  contact.imsi               [contact] Subscriber IMSI (15 digits, valid MCC, context required)
  contact.mac_address        [contact] Device MAC address (context required)
  contact.user_ip            [contact] Routable public IPv4 address with user/client context
  contact.gps_location       [contact] Precise GPS coordinates (latitude/longitude)
  contact.dob                [contact] Date of birth field (DOB)
  contact.physical_address   [contact] Structured physical / home / billing address field
  contact.security_qa        [contact] Mother's maiden name / security question answer
  contact.special_category_gdpr [contact] GDPR Art. 9 special category personal data (health, biometric, ethnicity, religion)
  contact.person_full_name   [contact] Popular US & European full name (Latin, Cyrillic, Greek; diacritics, hyphens, apostrophes)
  crypto.bip39_mnemonic      [crypto] BIP-39 mnemonic seed phrase (12/15/18/21/24 words, checksum validated)
  crypto.btc_wif             [crypto] Bitcoin Wallet Import Format (WIF) private key (Base58Check 0x80)
  crypto.bip32_xprv          [crypto] BIP-32 extended private key (xprv/yprv/zprv, Base58Check)
  crypto.btc_address         [crypto] Bitcoin address (Bech32/Bech32m or Base58Check P2PKH/P2SH)
  crypto.eth_address         [crypto] Ethereum address (EIP-55 mixed-case Keccak-256 checksum)
  recovery.onepassword_secret_key [crypto] 1Password Secret Key (A3-6-6-5-5-5-5 or A3-6-11-5-5-5)
  recovery.bitlocker_key     [crypto] Windows BitLocker 48-digit recovery key (8x6 digits divisible by 11)
  recovery.age_secret_key    [crypto] age encryption secret key (AGE-SECRET-KEY-1..., Bech32)
  recovery.apple_filevault_key [crypto] Apple FileVault / iCloud recovery key (6x4 or 7x4 alphanumeric, context required)

Composite rules (--only/--exclude composite or exact ID):
  composite.multi_pii_line   [contact] Escalation when >= 2 distinct non-overlapping uncertain PII rules match on one line
  composite.pii_table_dump   [contact] CSV/TSV dump with >= 3 PII header columns and >= 3 data rows
  composite.bulk_emails      [contact] > 50 distinct emails in a built-in path-ignored metadata file

Binary detectors (--only binary or binary.<kind>):
  binary.sqlite_db           [binary_dump] SQLite 3 database (magic bytes)
  binary.pg_dump             [binary_dump] PostgreSQL custom dump (magic bytes)
  binary.parquet             [binary_dump] Apache Parquet file (magic bytes)
  binary.excel               [binary_dump] Excel OOXML spreadsheet (.xlsx)
  binary.archive             [binary_dump] Archive / compressed dump (.zip/.tar/.gz/.7z/.rar/.bak/.dump)
  binary.database_backup     [binary_dump] Binary database/backup file (.sqlite/.db/.dump/.bak/.rdb/.ldb/.pkl/.arrow/.feather/.avro/.orc/.h5/.hprof/.mdmp, core dumps)
```

</details>

## Diagnostics (`veripii doctor`)

Run `veripii doctor` to inspect your local environment without scanning files or making network calls:

```bash
veripii doctor          # human-readable checklist (binary flavor, PDF, veripii.toml, Git/hooks, OCR, AI agent configs)
veripii doctor --json   # machine-readable JSON diagnostics (exits 0 when healthy, 2 if veripii.toml/baseline is invalid)
```

## Shell Completions

```bash
# Fish
veripii completions fish > ~/.config/fish/completions/veripii.fish

# Zsh
mkdir -p ~/.zfunc && veripii completions zsh > ~/.zfunc/_veripii

# Bash
source <(veripii completions bash)
```

## Stability

Starting with **1.0.0**, `veripii` follows Semantic Versioning for its user-facing CLI, configuration, and machine-readable outputs. Minor (`1.x`) and patch (`1.x.y`) releases will keep the following interfaces backwards-compatible until `2.0.0`:

- **CLI flags and subcommands:** Existing subcommands (`scan`, `rules`, `config`, `models`, `hook`, `mcp`, `completions`), flag names, short flags, and default behaviors remain compatible. New subcommands and optional flags may be added in minor releases.
- **Exit codes:**
  - `0` — clean (or only `WARN` findings without `--warn-exit-code`)
  - `1` — `HARD_BLOCK` or `BLOCK` findings present (or inline `veripii:allow` with `--fail-on-inline-allow`)
  - `2` — configuration, git, I/O, or runtime error (or skipped files with `--fail-on-skipped`)
  - `3` — `WARN` findings present when `--warn-exit-code` is enabled
- **JSON, JSONL, and SARIF outputs & fingerprints:**
  - `--format json` (`tool`, `summary`, `findings`) and `--format jsonl` (`"type": "finding"` and `"type": "summary"` records) keep existing field names, types, verdict values, and summary/omitted fields (new optional fields may be added in minor releases).
  - SARIF 2.1.0 (`--format sarif`) structure, built-in rule IDs, `runs[].properties` (`omittedFindings`, `omitted`, `omittedResults`, `baseImage`, `pathIgnored`, `pathIgnoredByReason`, `commitTrailersSkipped`), and `partialFingerprints` computation remain stable so GitHub and GitLab code scanning alerts do not churn across `1.x` upgrades.
- **Configuration (`veripii.toml`) and inline suppressions:** Documented `veripii.toml` sections and keys (`[scan]` including `[[scan.path_ignores]]`, `[allowlist]`, `[categories.<id>]`, and `[[rules]]`) and inline `veripii:allow` syntax remain backwards-compatible across `1.x`; newly added keys are optional with backwards-compatible defaults.

**Not covered by the 1.0 compatibility guarantee:**
- Exact wording, colors, and table/heatmap layout of `--format human`, `--format markdown`, and `--format html`.
- Internal Rust workspace crate APIs (`veripii-core`, `veripii-sources`, etc.).
- Exact finding counts as detection rules, validators, and the offline `--ai` heuristic verifier are refined to reduce false positives and false negatives.
