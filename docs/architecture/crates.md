# Crates

[← Architecture](../ARCHITECTURE.md)

The workspace has eight crates. `veripii-core` defines the shared types and the scan engine; everything else plugs into it through traits. Only `veripii-cli` knows all of them. `veripii-net` is linked only into the `veripii-net` build (Cargo feature `net` of `veripii-cli`); the default binary does not depend on it.

```mermaid
flowchart TD
    CLI["veripii-cli<br/>commands, configuration, agent hook"]
    SOURCES["veripii-sources<br/>fs, git, stdin, ci, push hooks, containers"]
    RULES["veripii-rules<br/>built-in rules, veripii.toml rules"]
    AI["veripii-ai<br/>offline verifier for --ai"]
    REPORTERS["veripii-reporters<br/>report formats, progress"]
    VALIDATORS["veripii-validators<br/>checksums and test values"]
    CORE["veripii-core<br/>ScanUnit, ScanEngine, SensitiveText, traits"]
    NET["veripii-net<br/>registry downloads,<br/>veripii-net build only"]

    CLI --> SOURCES
    CLI -. "feature net" .-> NET
    NET --> SOURCES
    CLI --> RULES
    CLI --> AI
    CLI --> REPORTERS
    RULES --> VALIDATORS
    SOURCES --> CORE
    AI --> CORE
    REPORTERS --> CORE
    VALIDATORS --> CORE

    classDef hub stroke:#1f6feb,stroke-width:3px
    classDef optional stroke:#8c959f,stroke-dasharray:4 3
    class CORE hub
    class NET optional
```

Not drawn, to keep the picture readable: `veripii-cli` also uses `veripii-core` and `veripii-validators` directly, `veripii-net` uses `veripii-core`, `veripii-rules` uses `veripii-core`, and `veripii-core` uses `veripii-rules` and `veripii-validators` in its tests and benchmarks only.

| Crate | Holds | Main parts |
| :--- | :--- | :--- |
| `veripii-core` | The model and the engine | `model.rs` (`ScanUnit`, `Finding`, `Verdict`, `Location`), `pipeline.rs` (`ScanEngine::run`), `sensitive.rs` (`SensitiveText`, `RedactedMatch`, fingerprints), `traits.rs` (`Source`, `Validator`, `Verifier`, `Reporter`, `ProgressSink`) |
| `veripii-sources` | Everything that produces scan units | `fs.rs`, `git/` (`CliGitBackend`, per-commit, net diff, staged, history, push), `stdin.rs`, `ci.rs` (GitHub Actions, GitLab CI ranges), `push.rs` (hook input), `binary.rs` (magic bytes), `container/` (ZIP, TAR, GZ, zstd, xz, bzip2, office, SQLite, Parquet, PDF, e-mail) |
| `veripii-rules` | Rules | Built-in rule list with context words, `veripii.toml` loading, custom rules |
| `veripii-validators` | Checks that regular expressions cannot do | Luhn, IBAN, national ID checksums by country, contacts, device identifiers, person names, known test values |
| `veripii-ai` | The `--ai` second pass | `onnx_ner.rs` (local `tract-onnx` NER, feature `ml`), `model_bundle.rs`, `tokenizer.rs`, `decision_model.rs` (weighted features fallback), `guard.rs` (cache, call budget, timeout), `sanitize.rs` (cleans the context it scores), `bundle.rs` (`veripii models verify` and `pack`) |
| `veripii-reporters` | Output | `human`, `json`, `jsonl`, `sarif`, `markdown`, `html`, `github`, `gitlab-codequality`, extra `--report` files, progress on stderr |
| `veripii-net` | `scan image <reference>` in the `veripii-net` build | `reference.rs` (Docker reference rules), `auth.rs` (docker `config.json` and credential helpers, `GITHUB_TOKEN`, GitLab CI variables, the `WWW-Authenticate` challenge), `client.rs` (token flow, redirects without the token), `pull.rs` (manifest, platform, digest-checked blobs into a temporary OCI layout), `NetImageSource` |
| `veripii-cli` | The `veripii` binary | Argument parsing, configuration, exit codes, `hook` for AI agents, the PDF reader entry (`__pdf-worker`) |

## Notable dependencies

| Area | Crates |
| :--- | :--- |
| Matching | `regex` (linear time), `aho-corasick` (keyword prefilter), `rayon` (units in parallel) |
| Containers | `zip`, `tar`, `flate2`, `quick-xml`, `parquet` (feature `parquet`), `hayro-interpret` (feature `pdf`); SQLite is read by our own parser |
| Hashing and wiping | `blake3` (fingerprints), `zeroize` |
| Local ML (`ml`) | `tract-onnx` (feature `ml`, on by default; pure-Rust ONNX NER inference) |
| Git | none: the `git` command is run as a child process |
| Network (`veripii-net` only) | `ureq` (blocking HTTP, redirects off), `rustls` with `ring` (no OpenSSL), `webpki-roots` (Mozilla root certificates in the binary) |

`parquet` and `pdf` are Cargo features, on by default. Without them those files are skipped as `unsupported`.

`net` is a Cargo feature of `veripii-cli`, off by default. `cargo build --features net` gives the `veripii-net` build, released as `veripii-net-<version>-<target>` archives. CI checks with `cargo tree` that the default build has none of the network crates.
