# Data safety

[← Architecture](../ARCHITECTURE.md)

A scanner of personal data must not become a way to leak it. Raw values exist only in memory, only for as long as a check needs them, and they never reach a report, a log or the AI agent.

```mermaid
flowchart TD
    subgraph MEM["Scanner memory: raw values"]
        BYTES["File, blob or tool output<br/>(container data in buffers wiped on drop)"]
        MATCH["Match<br/>SensitiveText: no Display, no Serialize,<br/>no Clone, wiped on drop"]
        CTX["Context for the --ai pass<br/>sanitized before scoring"]
    end

    subgraph CHILD["PDF child process"]
        PDFTEXT["Page text"]
    end

    BYTES --> MATCH
    BYTES --> CTX
    BYTES -->|"PDF bytes on stdin"| PDFTEXT
    PDFTEXT -->|"framed text on stdout,<br/>stderr closed"| BYTES

    MATCH --> RED["RedactedMatch<br/>length and a 16-hex fingerprint:<br/>keyed BLAKE3 of rule and value"]
    MATCH --> LINEHASH["Line with every match replaced by &lt;REDACTED&gt;,<br/>then hashed"]

    RED --> REPORTS["Reports and logs<br/>human, json, jsonl, markdown, html,<br/>sarif, github, gitlab-codequality"]
    LINEHASH --> SARIF["SARIF partialFingerprints<br/>stable between runs"]
    SARIF --> REPORTS
    RED --> HOOKOUT["Agent hook answers<br/>rule and place only"]

    MATCH -. "--unsafe-unredacted (local debugging):<br/>preview in human, json, jsonl, markdown, html only" .-> REPORTS

    classDef raw stroke:#cf222e,stroke-width:2px
    classDef safe stroke:#1a7f37,stroke-width:2px
    class BYTES,MATCH,CTX,PDFTEXT raw
    class RED,LINEHASH,REPORTS,SARIF,HOOKOUT safe
```

## Rules the code keeps

| Rule | Where |
| :--- | :--- |
| A raw match is a `SensitiveText`: it cannot be printed, serialized or cloned, and its memory is wiped when it is dropped | `crates/veripii-core/src/sensitive.rs` |
| Reports get `length` and `fingerprint` only. The fingerprint key is random per process, so a fingerprint cannot be looked up in a table of known cards; set `VERIPII_FINGERPRINT_KEY` to compare fingerprints across runs | `RedactedMatch::from_raw` |
| Pseudonymization (`veripii redact --mode pseudonymize`, MCP `redact_text` / `read_redacted_file`) uses a dedicated key derived from `VERIPII_FINGERPRINT_KEY` (`veripii-pseudonym-key-v1`) or an ephemeral CSPRNG key in `Zeroizing<[u8; 32]>` per run/session, emitting 48-bit keyed BLAKE3 tokens (`<PREFIX>_<hex12>` / `user_<hex12>@example.invalid`) after normalizing case and separators | `pseudonym_key`, `pseudonym_for` (`crates/veripii-core/src/sensitive.rs`) |
| A baseline file is committed, so its fingerprints are keyed over the matched value with a secret from `VERIPII_FINGERPRINT_KEY` or a random one kept in the user's config directory (mode `0600`); without it the values cannot be guessed, and a scan that needs it stops | `BaselineKey`, `baseline_key.rs` |
| Interactive `[a]` ("allow everywhere") stores only `allowlist.key_id` (16 hex) and `allowlist.value_hashes` (domain-separated keyed BLAKE3 hashes, 64 hex) in the user's global `config.toml` — never raw PII, even in confirmation prompts; scans fail closed (exit 2) if `value_hashes` are configured without the matching key | `BaselineKey::allowlist_value_hash`, `global_config.rs` |
| Interactive explorer context and diff previews (`r` / `p`) perform a full scan including `Ignored`, `baseline`, `veripii:allow`, and `composite.*` hits, keep cached lines and diff buffers in `Zeroizing` memory, merge overlapping spans, mask raw PII as `<rule_id:len>` (or `<redacted line>` for composite/table-dump rows) unless `v` / `--unsafe-unredacted` is active, sanitize all terminal output against ANSI escapes, and verify file metadata and BLAKE3 content hash (size and `mtime` only for files > 2 MiB) before atomic writes (TOCTOU guard) | `crates/veripii-cli/src/interactive.rs`, `crates/veripii-cli/src/scanner.rs` |
| SARIF fingerprints are built from the rule, the path, the occurrence and the line with matches replaced, never from the value | `stable_sarif_fingerprint` |
| Data read from containers (including Avro, ORC, and Arrow/Feather streams and row buffers) sits in buffers that are wiped (`Zeroizing`), the PDF reply included | `crates/veripii-sources/src/container/` |
| The panic hook prints only the place in the code, not the message, which could hold data | `crates/veripii-cli/src/main.rs` |
| The agent hook never repeats a matched value in its answer: the answer goes back to the model | `crates/veripii-cli/src/agent_hook.rs` |
| `--unsafe-unredacted` adds the value as `preview` to human, JSON, JSONL, Markdown and HTML reports; SARIF, GitHub and GitLab formats ignore it | `crates/veripii-reporters/` |
| No network access in the `veripii` binary; the `--ai` model is built in or loaded from a local path (`--ai-model`) | `crates/veripii-ai/` |
| The `veripii-net` build connects only for `scan image <reference>`: to that registry, its token service and the hosts it redirects blobs to; the token goes to the registry only | `crates/veripii-net/src/client.rs` |
| Registry passwords and tokens come from docker `config.json` or CI variables, never from arguments; they are kept in `Zeroizing` buffers and never printed | `crates/veripii-net/src/auth.rs` |
| A downloaded image sits in a temporary folder only the user can read, removed when the scan ends | `crates/veripii-net/src/pull.rs` |
| Destructive image redaction (`veripii redact-image`, and `veripii redact` for PNG/JPEG/WebP) enforces pre-decode RGBA memory limits (`width * height * 4 <= 256 MiB`, doubled for EXIF rotation), rejects animated APNG/WebP, zeroes RGB under fully transparent pixels (`alpha == 0`), overwrites detected PII/PCI rectangles with an opaque fill and clipped bitmap label, re-encodes from scratch with all metadata stripped, wipes decoded pixel buffers on drop, and fails closed if OCR is unavailable, returns invalid boxes, produces an empty clipped box, or still detects PII after 2 passes | `crates/veripii-cli/src/redact_image.rs`, `crates/veripii-sources/src/container/ocr.rs` |
| Clipboard guard (`veripii clip`) holds clipboard content and undo backups solely in `Zeroizing<String>` RAM (never written to disk), enforces a 10 MiB limit (pre-allocated) and 5 s subprocess timeout, sets explicit UTF-8 locale (`LC_ALL=en_US.UTF-8` on macOS, UTF-8 console encoding on Windows), sends clipboard writes only over stdin pipes (never `argv`), re-reads the clipboard before apply/undo and aborts (exit `1`) on concurrent changes, prints strictly masked previews/JSON for both `-` and `+` lines (hiding `composite.multi_pii_line` rows), and performs 2-pass verified redaction | `crates/veripii-cli/src/clip.rs` |
| Folder watcher (`veripii watch`) is strictly read-only, delegates file reading to `FsSource` (10 MiB chunks for text, 512 MiB cap for containers; archives and databases are judged by their contents and only `binary.pg_dump` and `binary.database_backup` alert on their own), skips symlinks/special files/temp downloads/`exclude_paths`, masks PII inside all displayed/JSONL/warning/notification paths regardless of `exclude_paths`/`path_ignores`, strips control and Unicode bidi chars, escapes Pango markup for `notify-send`, emits zero-leak JSONL (`finding` and `skipped` events), and passes notification text strictly via `argv` after `--` with a 3 s timeout | `crates/veripii-cli/src/watch.rs`, `crates/veripii-cli/src/scanner.rs` |
| Git leak attribution (`veripii scan git --blame`) runs `git` with `GIT_SAFE_CONFIG_ARGS` (`--no-replace-objects`, `-c core.fsmonitor=false`, etc.), `--no-textconv`, `--no-ignore-revs-file` (a missing `blame.ignoreRevsFile` cannot change the author), and `--` before paths, strips ANSI/CSI escapes, bidi overrides, and control chars before masking PII/emails in commit authors via the compiled-in default rules + custom `[[rules]]` from the effective config and from every `veripii.toml` between the target and the root of its Git repository (never above that root; outside a repository only the target's own; a config is read once through a checked open file and refused with exit `2` when its real path leaves that boundary or it is not a regular file, and its errors never quote it; a `core.worktree` that disagrees with the folder holding `.git` is refused with exit `2`; all rule sets search the original text, and all matches are merged before anything is replaced, so overlapping matches leave no remainder; an uncertain match position hides the whole text or path component), binds each finding to the real path of its scanned unit (an internal number that is removed before any reporter), so files with the same masked path keep their own presence, commit and author; follows an image or archive through renames but not through copies, so a copy belongs to the commit that added it; and a finding without a known unit gets no attribution; the real path is never written to the output; and emits fixed remediation hints with zero raw PII | `crates/veripii-cli/src/git_blame.rs`, `crates/veripii-reporters/` |
| Compliance evidence attestation (`veripii audit --attest`) fails closed (exit `2`) on `--unsafe-unredacted`, shallow `--git-history` clones, and 0 active compliance text rules; sanitizes bidi/control chars before masking PII in paths/branches via the compiled-in default rules + custom `[[rules]]` from the effective config and from every `veripii.toml` between the target and the root of its Git repository (never above that root; outside a repository only the target's own; a config is read once through a checked open file and refused with exit `2` when its real path leaves that boundary or it is not a regular file, and its errors never quote it; a `core.worktree` that disagrees with the folder holding `.git` is refused with exit `2`; all rule sets search the original text, and all matches are merged before anything is replaced, so overlapping matches leave no remainder; an uncertain match position hides the whole text or path component); masks finding paths from their original text, because the engine has already replaced matches of the scan rules in them, and hides the whole component when the original is not certain; exits `2` when one of these configs cannot be loaded; masks paths in its error messages, and leaves them out when the masker is not ready yet; reads the dirty state with `git status --ignore-submodules=all` and every `filter.*` command switched off, including names that are not UTF-8 (passed as raw bytes on Unix, exit `2` elsewhere) and exit `2` when the Git config cannot be listed; escapes Markdown cells/tags/links; excludes only exact generated output files inside the target (`excluded_output_paths`); records all weakening settings, including the allowlist counters (`allowlist_values_count`, `allowlist_hashes_count`), in `compliance.scope` (JSON and Markdown); computes a deterministic SHA-256 (`statement_sha256` over compact `statement` JSON in original key order); and writes `attestation.json`, `attestation.md`, and `attestation.sha256` atomically while refusing symlinks | `crates/veripii-cli/src/audit.rs`, `crates/veripii-cli/src/fs_atomic.rs` |

## What is not covered

* Memory the operating system or a library copies on its own (pipe buffers, the PDF library inside the child, decompressor windows) is not wiped by `veripii`. The child process ends right after the file, and its memory goes with it.
* A blocked prompt can stay in the agent's own history; see the README section "AI Agents".
* Image redaction relies on offline OCR (`tesseract` or macOS Apple Vision); stylized, low-contrast, handwritten, or rotated text may be missed. When OCR reports `0` regions, `veripii redact-image` prints a warning to visually inspect the output.
