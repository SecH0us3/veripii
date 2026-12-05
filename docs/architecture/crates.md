# Crates

[← Architecture](../ARCHITECTURE.md)

The workspace has seven crates. `veripii-core` defines the shared types and the scan engine; everything else plugs into it through traits. Only `veripii-cli` knows all of them.

```mermaid
flowchart TD
    CLI["veripii-cli<br/>commands, configuration, agent hook"]
    SOURCES["veripii-sources<br/>fs, git, stdin, ci, push hooks, containers"]
    RULES["veripii-rules<br/>built-in rules, veripii.toml rules"]
    AI["veripii-ai<br/>offline verifier for --ai"]
    REPORTERS["veripii-reporters<br/>report formats, progress"]
    VALIDATORS["veripii-validators<br/>checksums and test values"]
    CORE["veripii-core<br/>ScanUnit, ScanEngine, SensitiveText, traits"]

    CLI --> SOURCES
    CLI --> RULES
    CLI --> AI
    CLI --> REPORTERS
    RULES --> VALIDATORS
    SOURCES --> CORE
    AI --> CORE
    REPORTERS --> CORE
    VALIDATORS --> CORE

    classDef hub stroke:#1f6feb,stroke-width:3px
    class CORE hub
```

Not drawn, to keep the picture readable: `veripii-cli` also uses `veripii-core` and `veripii-validators` directly, `veripii-rules` uses `veripii-core`, and `veripii-core` uses `veripii-rules` and `veripii-validators` in its tests and benchmarks only.

| Crate | Holds | Main parts |
| :--- | :--- | :--- |
| `veripii-core` | The model and the engine | `model.rs` (`ScanUnit`, `Finding`, `Verdict`, `Location`), `pipeline.rs` (`ScanEngine::run`), `sensitive.rs` (`SensitiveText`, `RedactedMatch`, fingerprints), `traits.rs` (`Source`, `Validator`, `Verifier`, `Reporter`, `ProgressSink`) |
| `veripii-sources` | Everything that produces scan units | `fs.rs`, `git.rs` (`CliGitBackend`, per-commit, net diff, staged, history, push), `stdin.rs`, `ci.rs` (GitHub Actions, GitLab CI ranges), `push.rs` (hook input), `binary.rs` (magic bytes), `container/` (ZIP, TAR, GZ, office, SQLite, Parquet, PDF) |
| `veripii-rules` | Rules | Built-in rule list with context words, `veripii.toml` loading, custom rules |
| `veripii-validators` | Checks that regular expressions cannot do | Luhn, IBAN, national ID checksums by country, contacts, device identifiers, person names, known test values |
| `veripii-ai` | The `--ai` second pass | `decision_model.rs` (weighted features, no neural network), `guard.rs` (cache, call budget, timeout), `sanitize.rs` (cleans the context it scores), `bundle.rs` (`veripii models verify` and `pack`) |
| `veripii-reporters` | Output | `human`, `json`, `jsonl`, `sarif`, `markdown`, `html`, `github`, `gitlab-codequality`, extra `--report` files, progress on stderr |
| `veripii-cli` | The `veripii` binary | Argument parsing, configuration, exit codes, `hook` for AI agents, the PDF reader entry (`__pdf-worker`) |

## Notable dependencies

| Area | Crates |
| :--- | :--- |
| Matching | `regex` (linear time), `aho-corasick` (keyword prefilter), `rayon` (units in parallel) |
| Containers | `zip`, `tar`, `flate2`, `quick-xml`, `parquet` (feature `parquet`), `hayro-interpret` (feature `pdf`); SQLite is read by our own parser |
| Hashing and wiping | `blake3` (fingerprints), `zeroize` |
| Git | none: the `git` command is run as a child process |

`parquet` and `pdf` are Cargo features, on by default. Without them those files are skipped as `unsupported`.
