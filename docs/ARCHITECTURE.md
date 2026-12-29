# Architecture

How `veripii` works, as it is on `main`. This page is the short version. The pages in [`docs/architecture/`](architecture/) go into detail.

The diagrams are [Mermaid](https://mermaid.js.org/); GitHub and GitLab draw them in the browser. [RFC-001](RFC-001-architecture.md) records the original design and the threat model; where it differs from these pages, these pages describe the code.

## Overview

```mermaid
flowchart TD
    DEV["Developer machine<br/>CLI, clip, watch, pre-commit, pre-push"]
    SERVER["Git server<br/>pre-receive"]
    CI["CI<br/>GitHub Action, GitLab job"]
    AGENT["AI coding agent<br/>Claude Code, Codex, Cursor hooks,<br/>MCP server"]

    DEV --> READ["1 Read<br/>files, Git commits and history, stdin,<br/>saved or downloaded container images"]
    SERVER --> READ
    CI --> READ
    AGENT --> READ
    READ --> OPEN["2 Open containers & OCR<br/>ZIP, 7z, RAR, TAR, GZ, zstd, xz, bzip2,<br/>Office, SQLite, Parquet, PDF (+attachments),<br/>PCAP, .DS_Store, HAR,<br/>e-mail, image/video metadata, offline OCR"]
    OPEN --> FIND["3 Find candidates<br/>keyword prefilter, then regex<br/>on content, metadata, OCR & filenames"]
    FIND --> CHECK["4 Check each candidate<br/>checksums, context words, allowlists"]
    CHECK -->|"certain"| BLOCK["HARD_BLOCK or BLOCK"]
    CHECK -->|"not sure"| VERIFY["5 Offline verifier<br/>only with --ai"]
    CHECK -->|"test value or allowed"| IGNORED["IGNORED"]
    VERIFY --> BLOCK
    VERIFY --> WARN["WARN"]
    BLOCK --> REPORT["6 Report without the values<br/>exit code 0, 1, 2 or 3"]
    WARN --> REPORT
    IGNORED --> REPORT

    classDef input stroke:#1f6feb,stroke-width:2px
    classDef block stroke:#cf222e,stroke-width:2px
    classDef warn stroke:#bf8700,stroke-width:2px
    classDef quiet stroke:#8c959f,stroke-dasharray:4 3
    class DEV,SERVER,CI,AGENT input
    class BLOCK block
    class WARN warn
    class IGNORED quiet
```

1. **Read.** A source turns its input into scan units: lines of a file, lines added by a commit, a commit message, a file in an image layer. The `veripii` binary has no network code; only the separate `veripii-net` build downloads an image from a registry, and only for `scan image <reference>`. Nothing else is ever sent over the network.
2. **Open containers & OCR.** Archives (including 7z and RAR), office files, databases, PDF files (including embedded attachments), image/video metadata and offline OCR on images and scanned PDF pages run in memory or a bounded subprocess, under limits. What cannot be read is reported as *skipped*, never as clean.
3. **Find candidates.** A fast keyword search picks the rules worth running on each line, metadata/OCR output and normalized filename or directory path; only those regular expressions run.
4. **Check.** Checksums (Luhn, IBAN, national IDs), words around the value, the CSV header, inline `veripii:allow`, allowlists and known test values decide the verdict.
5. **Verify.** With `--ai`, findings the rules are not sure about get a score from a small built-in model (no network, no neural network). Without it they stay `WARN`.
6. **Report.** Reports carry a length and a keyed fingerprint instead of the value. Local human-format scans can open an interactive explorer to review active findings, update global exclusions, or launch a bounded OS file-opener subprocess (`open`, `xdg-open`, `notepad.exe`, `explorer.exe`) for safe local files. The exit code tells CI or the hook what to do.

## Detailed pages

| Page | What it shows |
| :--- | :--- |
| [Crates](architecture/crates.md) | The eight crates, what each holds, how they depend on each other, the `veripii-net` build |
| [Scan pipeline](architecture/scan-pipeline.md) | From a source to a verdict: scan units, the per-line checks, the second pass, reports and exit codes |
| [Containers](architecture/containers.md) | How archives, office files, databases, PDF files and container images are opened; image downloads in `veripii-net`; limits and skip reasons; the PDF child process |
| [Entry points](architecture/entry-points.md) | Commands, Git hooks, CI templates, the agent hook, the MCP server, the optional Desktop UI (`desktop/`), and which source each one uses |
| [Data safety](architecture/data-safety.md) | Where raw values live, how they are wiped, what reaches reports, logs and the agent |

## Keeping the diagrams current

A pull request that adds, removes or moves a crate, a source, a container format, a scan stage, an entry point or a process boundary updates these pages in the same pull request. `scripts/check-architecture.sh` runs in CI and fails when a crate, a container format, a scan unit kind or a `scan` subcommand is missing from them.
