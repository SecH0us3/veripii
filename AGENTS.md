# AGENTS.md — Instructions for AI Agents

This file defines mandatory conventions and synchronization rules for AI coding agents working in `veripii`.

## 1. Mandatory `README.md` <-> `--help` Synchronization

Whenever you add, remove, rename, or modify any CLI flags, subcommands, exit codes, output formats, or built-in detection rules/analyzers:

1. Build or run the CLI binary (`cargo run --bin veripii -- ...`).
2. Regenerate and update the corresponding sections in `README.md` so they match the exact live output of:
   - `veripii --help`
   - `veripii scan --help`
   - `veripii scan git --help`
   - `veripii models --help`
   - `veripii rules list`
3. Keep both the **Detected Data Types & Rules** table, **Output Formats** table, and **CLI Reference (`--help`)** blocks in `README.md` strictly in sync with the binary output. Never leave `README.md` stale after a CLI or rule change.

## 2. Architecture & Security Invariants

- **No `unsafe`:** All workspace crates enforce `#![forbid(unsafe_code)]`.
- **Zero-Leak by Construction:** Raw PII/PCI values must stay wrapped in `SensitiveText` (zeroized on drop, never serialized or logged in default redacted mode).
- **Supply-Chain Pinning:**
  - All GitHub Actions in `.github/workflows/*`, `action.yml`, and `templates/github/*` must be pinned to full 40-char commit SHAs.
  - All Docker `FROM` images in `Dockerfile` and `Dockerfile.release` must be pinned by `@sha256:...` digest and run as numeric non-root `USER 65532:65532`.
- **Synthetic Test Vectors:** If you add synthetic test vectors that trigger Betterleaks, scope `.gitleaks.toml` allowlists narrowly to the exact file path and regex.

## 3. Required Local Verification Before Commit

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked --bin veripii -- --config .github/veripii-self.toml scan fs .
```
