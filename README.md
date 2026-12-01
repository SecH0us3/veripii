# veripii

Autonomous, 100% offline **PII/PCI scanner** for Git repositories and CI/CD pipelines, built in Rust.

## Key Capabilities

* **Zero-Leak by Construction:** raw PII/PCI values are wrapped in `SensitiveText` (zeroized on drop, never serialized or logged). Output only contains file, line, rule ID, length, and BLAKE3 fingerprint (`--unsafe-unredacted` is strictly opt-in).
* **Multi-Stage Funnel:**
  1. **Sources (`SourceRegistry`):** Unix `stdin` pipe (`cat file | veripii`), filesystem (`.gitignore`-aware + dangerous binary magic-bytes detection for `.sqlite`, `.db`, `.dump`, `.bak`, `.xlsx`, `.parquet`), Git diff (`--mode commits` per-commit by default like Gitleaks/Betterleaks, plus `net-diff` and `staged`), Git full history (`--all-history` with blob OID deduplication), and auto-detected CI PR/MR (`scan ci` for GitHub Actions / GitLab CI).
  2. **Fast Pre-filter:** SIMD `aho-corasick` + linear-time `regex` (no ReDoS).
  3. **Native Checksums & Synthetic Allowlists:** Visa/MC/Amex/Discover/UnionPay/Mir/JCB/Diners (Luhn), CVV (context-required), IBAN (ISO 7064 mod 97), US ABA routing (3-7-1), US SSN/ITIN, DE Steuer-IdNr & RVNR, FR NIR (incl. `2A`/`2B`), UK NINO, ES DNI/NIE, IT Codice Fiscale, PL PESEL, NL BSN, SE Personnummer, Email, E.164 phones, and inline `veripii:allow [rule_id]`.
  4. **Optional Embedded AI Decision Model (`--ai` / `--no-ai`):** runs as a dedicated Pass 2 over `UNCERTAIN` findings, outputting calibrated `p_real_pii` + `reason_code`, with prompt-injection sanitization, context-hash cache, call budget, and safe fallback to `WARN`. `HARD_BLOCK` findings can never be downgraded by AI.
* **Live Progress (`stderr`):** single-screen colored dashboard in interactive TTYs; throttled line-by-line progress with `NO_COLOR` by default in CI/non-TTY (`--color auto|always|never`).

## Installation

### Prebuilt Binaries (GitHub Releases)

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/SecH0us3/veripii/releases):

* **Linux:** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (`.tar.gz`)
* **macOS:** `aarch64-apple-darwin` (Apple Silicon), `x86_64-apple-darwin` (Intel) (`.tar.gz`)
* **Windows:** `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` (`.zip`)

Verify checksums and Cosign keyless OIDC signatures before running:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github\.com/SecH0us3/veripii/" \
  SHA256SUMS.txt
```

### Docker (GitHub Container Registry)

Multi-arch (`linux/amd64`, `linux/arm64`) distroless images are published to GHCR:

```bash
docker run --rm -v "$PWD:/work" -w /work ghcr.io/sech0us3/veripii:latest scan fs .
```

## Usage Examples

```bash
# 1. Unix pipe (auto-detects stdin)
cat export.csv | veripii --format sarif > report.sarif
cat payload.txt | veripii --decode-base64 --format jsonl

# 2. Local directory / file scan
veripii scan fs ./crates

# 3. Git PR/MR per-commit scan (default) or full history
veripii scan git --base origin/main --head HEAD
veripii scan git --all-history

# 4. Auto-detect GitHub Actions / GitLab CI PR/MR range with AI verification
veripii --ai scan ci --format sarif > veripii.sarif

# 5. Validate veripii.toml and run built-in + custom rule self-tests
veripii --config veripii.toml config check

# 6. Inspect, verify, or pack single-file AI weights
veripii models info
veripii models verify --file weights.onnx --sha256 <HEX>
veripii models pack --binary target/release/veripii --weights weights.onnx --output veripii-airgapped
```

> **Note for macOS:** After running `veripii models pack` on a Mach-O binary, re-sign the output binary locally with `codesign -s - veripii-airgapped` if Gatekeeper/code-signing requires it.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Clean (or only `WARN` findings when `--warn-exit-code` is not set) |
| `1` | `HARD_BLOCK` or `BLOCK` findings present (or `veripii:allow` when `--fail-on-inline-allow` is set) |
| `2` | Configuration, git (including shallow clone), or runtime error |
| `3` | `WARN` findings present when `--warn-exit-code` is enabled (e.g. GitLab `allow_failure: exit_codes: [3]`) |

## Documentation & Integrations

* Architecture & Threat Model: [docs/RFC-001-architecture.md](docs/RFC-001-architecture.md)
* GitHub Actions workflow template: [templates/github/veripii-pr.yml](templates/github/veripii-pr.yml)
* GitLab CI template: [templates/gitlab/veripii.gitlab-ci.yml](templates/gitlab/veripii.gitlab-ci.yml)
* Pre-commit hooks: [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)

## Shell Completions

```bash
# Fish
veripii completions fish > ~/.config/fish/completions/veripii.fish

# Zsh
mkdir -p ~/.zfunc && veripii completions zsh > ~/.zfunc/_veripii

# Bash
source <(veripii completions bash)
```
