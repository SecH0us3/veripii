# Scan pipeline

[← Architecture](../ARCHITECTURE.md)

`ScanEngine::run` in `crates/veripii-core/src/pipeline.rs` drives every scan. It pulls scan units from one source, checks them in parallel, writes certain findings to the report as soon as they are found, and decides the uncertain ones in a second pass at the end.

## From a source to a report

```mermaid
flowchart TD
    SOURCE["Source.stream()<br/>fs, git, stdin, ci, pre-push, pre-receive"]
    SOURCE --> EXCL{"exclude_paths<br/>matches the file<br/>or its container?"}
    EXCL -->|"yes"| DROP["Dropped"]
    EXCL -->|"no"| PATHSCAN["File/directory name scan<br/>(unless --no-scan-filenames)"]
    PATHSCAN --> UNITS{"ScanUnit kind"}

    UNITS -->|"Skipped"| SKIP["Counted by reason<br/>--fail-on-skipped / scan.fail_on_skipped<br/>makes it exit 2"]
    UNITS -->|"other kinds"| BATCH["Batches of 32 units or 64 MB<br/>checked in parallel (rayon)<br/>a text of 1 MB or more: by ranges of lines"]
    BATCH -->|"BinaryArtifact"| BIN["binary.* rule<br/>database, dump, spreadsheet, archive"]
    BATCH -->|"Text, DiffLines,<br/>GitMessage, Correlation"| LINES["Each line: see the next diagram<br/>Text: every line, CSV header kept as context<br/>DiffLines: added lines only<br/>GitMessage: commit and tag messages<br/>Correlation: tfstate lines, composite rules only"]

    LINES --> CERTAIN["HARD_BLOCK, BLOCK, IGNORED"]
    LINES --> UNCERTAIN["UNCERTAIN<br/>kept with its context"]
    BIN --> CERTAIN
    CERTAIN --> CAP["Per file: 100 findings of a rule<br/>and verdict listed (--max-findings-per-file),<br/>the rest only counted"]
    UNCERTAIN --> CAP
    CAP -->|"certain"| WRITE["Reporter.write_finding<br/>at once, while scanning goes on"]
    CAP -.->|"over the limit"| FINISH

    CAP -->|"uncertain"| PASS2{"Second pass<br/>--ai on?"}
    PASS2 -->|"no"| W1["WARN"]
    PASS2 -->|"yes"| GUARD["guard: cache by context hash,<br/>budget --max-ai-calls"]
    GUARD -->|"over budget"| W1
    GUARD --> MODEL["sanitize context,<br/>score with ONNX NER (--ai-model)<br/>or built-in heuristic model"]
    MODEL -->|"score 0.85 or more"| B2["BLOCK"]
    MODEL -->|"between"| W1
    MODEL -->|"score 0.10 or less"| S2["SUPPRESSED_BY_AI"]
    W1 --> WRITE
    B2 --> WRITE
    S2 --> WRITE

    WRITE --> FINISH["Reporter.finish: summary<br/>exit code"]
    SKIP --> FINISH
    SOURCE -.->|"stream ended"| SUMMARIZE["Source.summarize()<br/>image: layers left out<br/>for --base-image"]
    SUMMARIZE --> FINISH
    FINISH -.->|"live TTY, human format,<br/>findings > 0, not CI"| EXPLORER["Interactive explorer<br/>preview, diff, redact, pseudonymize,<br/>image redact, baseline, exclude, delete"]

    classDef block stroke:#cf222e,stroke-width:2px
    classDef warn stroke:#bf8700,stroke-width:2px
    classDef quiet stroke:#8c959f,stroke-dasharray:4 3
    class CERTAIN,B2 block
    class W1,UNCERTAIN warn
    class SKIP,DROP,S2 quiet
```

Units are checked in parallel, and a text unit of 1 MB or more is also checked in parallel by ranges of about 256 KB of lines. Each line is still checked with the whole text around it (the line before it, the CSV header), so the findings, their order and their fingerprints are the same as from one thread; the emails of all ranges are counted together for `composite.bulk_emails`. File, directory, and archive entry paths are normalized and scanned once per unique path (`scan_filenames`, disabled with `--no-scan-filenames` or `scan.scan_filenames = false`), emitting findings with `line: None`.

A file with personal data on every line would list millions of findings, so at most 100 findings of one rule and verdict are listed per file (`max_findings_per_file`, counted across all units of the file). The rest are counted in the summary and the exit code and listed as `omitted` (file, rule, verdict, count); uncertain ones past the limit count as `WARN` without the second pass. The hook and the MCP server set no limit, because they hide every line with a finding.

Before the report is written, the source may add what it knows about the whole scan to the summary (`Source::summarize`, a no-op by default). `scan image` adds `base_image`: how many layers the image has and how many were left out because a `--base-image` has them. Those layers are left out on purpose, so they are not `Skipped` units and do not count for `--fail-on-skipped`.

Progress (`ProgressEvent`) goes to stderr all along: units scanned, findings by category, the `M/N` count of the second pass. The report goes to stdout, extra `--report FORMAT=PATH` files to disk.

## Checks on one line

```mermaid
flowchart TD
    LINE["One line of a unit"] --> PRE{"Keyword prefilter<br/>(Aho-Corasick)<br/>any rule worth running?"}
    PRE -->|"no"| NONE["Nothing to do"]
    LINE -.->|"always on / --decode-base64"| DECODE["Decoded tokens go through<br/>the same checks:<br/>JWT payloads, URL/form query<br/>(%XX, %25XX, +), JSON \\uXXXX,<br/>and opt-in Base64"]
    PRE -->|"yes"| REGEX["Regular expressions<br/>of the candidate rules only"]
    REGEX --> VALID["Validator<br/>Luhn, IBAN, national ID checksums,<br/>known test values"]
    VALID --> CONTEXT["Context words<br/>on the line, in the CSV header,<br/>on the line before"]
    CONTEXT --> ALLOW{"Allowed?<br/>inline veripii:allow,<br/>[scan] allowlist, test value,<br/>path ignore"}
    ALLOW -->|"yes"| IGN["IGNORED<br/>with the reason"]
    ALLOW -->|"no"| BASE{"Rule's base verdict<br/>and what the checks found"}
    BASE -->|"valid checksum"| HB["HARD_BLOCK"]
    BASE -->|"strong match"| BL["BLOCK"]
    BASE -->|"weak match"| UN["UNCERTAIN"]
    HB --> COMP["Composite rules<br/>several kinds of data on one line,<br/>a table header full of personal columns,<br/>many emails together,<br/>name next to email"]
    BL --> COMP
    UN --> COMP
    COMP --> KNOWN{"In the baseline?<br/>--baseline, applied in ScanEngine::run<br/>before the per-file limit and AI"}
    KNOWN -->|"yes"| IGN
    KNOWN -->|"no"| REPORT["Listed up to the per-file limit,<br/>UNCERTAIN goes to the second pass"]

    classDef block stroke:#cf222e,stroke-width:2px
    classDef warn stroke:#bf8700,stroke-width:2px
    classDef quiet stroke:#8c959f,stroke-dasharray:4 3
    class HB,BL block
    class UN warn
    class IGN,NONE quiet
```

## Verdicts and exit codes

| Verdict | Meaning | Exit code |
| :--- | :--- | :--- |
| `HARD_BLOCK` | Certain: a valid checksum, a database dump. The second pass cannot lower it | `1` |
| `BLOCK` | Strong match, or confirmed by the second pass | `1` |
| `WARN` | Not sure, and the second pass is off, over budget, or undecided | `0`, or `3` with `--warn-exit-code` |
| `SUPPRESSED_BY_AI` | The second pass scored it as not personal data; kept in machine-readable reports | `0` |
| `IGNORED` | Test value, allowlist, inline `veripii:allow`, path ignore, `--baseline` (`baseline_ignored`); counted for audit | `0` (`1` for `veripii:allow` with `--fail-on-inline-allow`) |

Exit code `2` means a configuration, Git or runtime error, or skipped files with `--fail-on-skipped` / `scan.fail_on_skipped`.
