# Entry points

[← Architecture](../ARCHITECTURE.md)

Every way of running `veripii` ends in the same scan engine; they differ in the source that feeds it and in what happens with the result.

```mermaid
flowchart LR
    CLI["Developer: veripii scan fs,<br/>scan stdin, clip, watch, triage,<br/>redact, redact-image or a pipe"]
    IMAGE["Developer or CI: saved image<br/>scan image --input"]
    PULL["Developer or CI: image in a registry<br/>veripii-net scan image REFERENCE"]
    PRECOMMIT["Developer: pre-commit framework<br/>scan git --mode staged"]
    PREPUSH["Developer: pre-push hook<br/>scan pre-push"]
    AGENT["Developer: Claude Code,<br/>Codex or Cursor hook<br/>veripii hook"]
    MCP["AI agent: MCP client<br/>or Claude Desktop extension<br/>veripii mcp"]
    PRERECEIVE["Git server: pre-receive hook<br/>scan pre-receive"]
    ACTION["CI: GitHub Action<br/>scan ci, or scan image<br/>with the image input,<br/>PR comment"]
    GITLAB["CI: GitLab templates<br/>scan ci, or scan image<br/>on a saved image artifact,<br/>SARIF artifact"]
    GITCMD["CI: any<br/>scan git --base --head<br/>or --all-history"]
    AUDIT["Compliance: veripii audit<br/>--attest --preset"]

    CLI --> FS["FsSource<br/>StdinSource"]
    IMAGE --> IMG["ImageSource<br/>every layer and the settings"]
    ACTION --> IMG
    GITLAB --> IMG
    PULL --> NETIMG["NetImageSource<br/>downloads to a temporary folder"]
    NETIMG --> IMG
    PRECOMMIT --> GIT["GitDiffSource"]
    ACTION --> CIAUTO["CiAutoSource<br/>range from the CI event"]
    GITLAB --> CIAUTO
    CIAUTO --> GIT
    GITCMD --> GIT
    GITCMD --> HIST["GitHistorySource"]
    AUDIT --> FS
    AUDIT --> HIST
    PREPUSH --> PUSH["GitPushSource<br/>refs from the hook input"]
    PRERECEIVE --> PUSH
    AGENT --> MEM["Units built in memory<br/>from the agent's event"]
    MCP --> MEM

    FS --> ENGINE["ScanEngine"]
    IMG --> ENGINE
    GIT --> ENGINE
    HIST --> ENGINE
    PUSH --> ENGINE
    MEM --> ENGINE

    classDef input stroke:#1f6feb,stroke-width:2px
    classDef hub stroke:#1f6feb,stroke-width:3px
    class CLI,IMAGE,PULL,PRECOMMIT,PREPUSH,AGENT,MCP,PRERECEIVE,ACTION,GITLAB,GITCMD,AUDIT input
    class ENGINE hub
```

## Commands

| Command | Source | Used by |
| :--- | :--- | :--- |
| `veripii scan fs <path>` | `FsSource`: walks a directory, respects `.gitignore` | Local checks (opens the interactive post-scan explorer on a live TTY when findings remain, unless `--no-interactive`), any CI |
| `veripii scan stdin`, `veripii scan -`, a pipe | `StdinSource` | Shell pipelines |
| `veripii redact [PATH]` | `StdinSource` (file or stdin) | Redacting PII/PCI in text files or shell pipelines (`--output`, `--in-place`), or delegating PNG/JPEG/WebP files to destructive image redaction |
| `veripii redact-image <FILE>` | `StdinSource` + `ocr_image_boxes` | Irreversible pixel overwrite with clipped label and full metadata stripping for PNG/JPEG/WebP (`--out`, `--in-place`, `--label`, `--fill`, fail-closed rescan) |
| `veripii clip` | `ClipboardBackend` (`SystemClipboard` via `pbpaste`/`pbcopy`, `wl-paste`/`wl-copy`, `xclip`/`xsel`, or PowerShell UTF-8 stdin pipe) | Explicit clipboard PII/PCI guard: inspect, `--redact`, `--pseudonymize`, `--clear`, `--dry-run`, interactive TTY prompt with RAM-only `Zeroizing` undo and concurrent-change guard (exits `1` without overwriting if clipboard changed; no background daemon) |
| `veripii watch [PATH]...` | Read-only polling + `FsSource` | Watches folders for new or modified files with two-tick stabilization, `scan fs` size limits (10 MiB regular/chunked, 512 MiB containers), masked PII paths, ignores temp downloads/symlinks/`exclude_paths`, optional `--jsonl` (`finding` and `skipped` events) and zero-leak `--notify` (`osascript` / `notify-send --` with Pango escaping) |
| `veripii triage [PATH]` | `FsSource` | Interactive review of findings (`[b]aseline`, `[i]gnore`, `veripii:allow`, or `[r]edact`) |
| `veripii scan image --input <file or folder>` | `ImageSource`: a container image saved by `docker save`, `podman save` or `skopeo copy`, every layer and the image settings; see [Containers](containers.md#container-images) | Local checks, GitHub Action (`image` input), `templates/gitlab/veripii-image.gitlab-ci.yml` |
| `veripii-net scan image <reference>` | `NetImageSource` (`veripii-net` build only): downloads one platform of the image into a temporary OCI layout, then `ImageSource`; `--base-image` may be a reference too; see [Containers](containers.md#images-from-a-registry) | CI after the image is pushed, without Docker |
| `veripii scan git --base A --head B` | `GitDiffSource`: every commit in `A..B` (`--mode commits`), the net diff (`--mode net-diff`) or the index (`--mode staged`); optional `--blame` adds introducing commit, sanitized author/date, `HEAD` presence, and remediation guidance | CI, pre-commit |
| `veripii scan git --all-history` | `GitHistorySource`: every reachable blob once, commit and tag messages; `--include-stashes` adds what older stash entries hold, `--scan-authors` adds author and committer names, `--blame` attributes each finding | Audits |
| `veripii audit [PATH]` | `FsSource` or `GitHistorySource` (`--git-history` with `--blame`) | Deterministic compliance audit (`--preset`, `--attest`, `--out-dir` / `--out-json` / `--out-md`, SHA-256 digest & Cosign/SSH signing instructions) |
| `veripii scan ci` | `CiAutoSource`: reads the PR or MR range from GitHub Actions or GitLab CI, stops with exit code `2` on a shallow clone | GitHub Action, GitLab template |
| `veripii scan pre-push` | `GitPushSource` with the refs Git passes on stdin | `templates/hooks/pre-push`, pre-commit framework |
| `veripii scan pre-receive` | `GitPushSource` for incoming refs on the server | `templates/hooks/pre-receive` |
| `veripii hook` | Units built from the agent's event | Claude Code, Codex, Cursor (`veripii hook install --agent claude\|codex\|cursor`) |
| `veripii mcp` | Units built from a tool call or a prompt: text (`StdinSource`), a file inside the chosen folders, or a patch (`units_from_patch`) | Any MCP client: Claude Code, Claude Desktop (also as the `veripii.mcpb` extension), Cursor, Codex |
| `veripii mcp install` | none: adds the server to the configuration of Claude Desktop, Cursor or Codex | People |
| `veripii rules`, `config`, `models`, `completions`, `doctor` | none: rule lists and self-tests, configuration init/check (merges `~/.config/veripii/config.toml` unless `--no-global-config`), verifier metadata, shell completion, environment diagnostics | People and CI setup |
| `veripii Desktop` (`desktop/`) | Any of `scan fs`, `scan git`, `scan image --input` via the local `veripii` binary | People who prefer a desktop GUI over a terminal |

CI environments, agent hooks, pre-push and pre-receive hooks, staged Git scans and stdin scans skip user configuration. The Action checks `--help` and passes `--no-global-config` when supported. The explorer permits deletion, in-place redaction, and `o` OS file opening only for local filesystem sources: pressing `o` crosses a process boundary to spawn a bounded OS opener (`open -t`/`open`/`open -R` on macOS, `xdg-open` on Linux for allowlisted types with a graphical session, `notepad.exe`/`explorer.exe` on Windows) while refusing symlinks, Git sources, and container entries. Git review leaves both the working tree and the index unchanged.

Git is read through the `git` command (`CliGitBackend`), not a library: it handles shallow and partial clones, LFS and every pack format. Blobs are read with one `git cat-file --batch` process and each blob is scanned once.

## Container images in CI

Neither CI entry point pulls an image: the build job saves it to a file, and the scan reads that file, so the released binary keeps no network code.

```mermaid
sequenceDiagram
    participant B as Build job
    participant A as GitHub Action or<br/>GitLab image job
    participant V as veripii

    B->>B: docker build, then docker save -o image.tar
    B->>A: image.tar (same runner, or a GitLab artifact)
    A->>A: install the release (Cosign + SHA-256),<br/>check that image.tar exists and<br/>that the release has scan image
    A->>V: scan image --input=image.tar<br/>--base-image=... --platform=...
    V-->>A: report (SARIF, github, summary JSON) and exit code
    Note over A: SARIF upload or artifact, PR comment,<br/>job fails on the exit code
```

The Action builds the arguments in `scripts/run-action-scan.sh` from the `image`, `base-image` (one path per line) and `platform` inputs, which reach the script only through environment variables. Each value is passed as `--flag=value`, so a path that starts with `-` stays a path. A release without `scan image` (`v0.4.0` and older) stops with exit code `2` and a message instead of reading `image` as a path. The GitLab job (`templates/gitlab/veripii-image.gitlab-ci.yml`) installs the release exactly like the merge request template and takes `VERIPII_IMAGE_INPUT`, `VERIPII_BASE_IMAGES` (separated by spaces) and `VERIPII_PLATFORM`.

## The agent hook

```mermaid
sequenceDiagram
    participant U as You
    participant A as Claude Code
    participant H as veripii hook
    participant M as Model

    U->>A: prompt, @files
    A->>H: UserPromptSubmit
    H-->>A: block on BLOCK or HARD_BLOCK (the value is not echoed)
    A->>H: PreToolUse (read a file, run a command, write, MCP call)
    H-->>A: deny on a finding, documents opened and checked inside, files over 10 MB denied
    A->>H: PostToolUse (tool output)
    H-->>A: lines with findings hidden
    A->>M: only what passed
```

If the hook fails or times out, the installed entries ask Claude Code to block (`"onFailure": "block"`). A command that cannot start is not such a failure: Claude Code lets the action through, so `veripii hook install --absolute-path` writes the full path of the binary for agents that do not see your shell's `PATH`. Limits of this approach are listed in the README section "AI Agents".

Codex and Cursor use the same checks (`crates/veripii-cli/src/codex_cursor_hook.rs`) with their own events and answers:

| Step | Claude Code | Codex | Cursor |
| :--- | :--- | :--- | :--- |
| Prompt | `UserPromptSubmit` | `UserPromptSubmit` | `beforeSubmitPrompt` (also attached files; not sent by `cursor-agent -p`) |
| File read | `PreToolUse` `Read` | none: files are read with commands | `beforeReadFile`, `preToolUse` `Read` |
| Command, edit, MCP call | `PreToolUse` | `PreToolUse` (`Bash`, `apply_patch`, `mcp__*`) | `preToolUse`; for `Shell` also the project files the command names |
| Tool output | `PostToolUse`: lines hidden | `PostToolUse`: whole output replaced | `postToolUse`: lines hidden in MCP output only |
| Hook failure | `"onFailure": "block"` | exit code `2` denies; no setting for crashes | `"failClosed": true` |

## The MCP server

`veripii mcp` keeps one process and the loaded rules for the whole session. It shares the scanner with the hook (`crates/veripii-cli/src/scanner.rs`). The model decides whether to call a tool, so the server helps an agent check data but does not guard anything. Its prompts (`check_file`, `check_text`) are picked by the person instead: the server runs the check while answering `prompts/get` and returns only the result.

Files are read only inside the folders given with `--root` (one or more). Without `--root` the current folder is used, except the root of the disk, where desktop apps start servers. `veripii mcp install` (`crates/veripii-cli/src/mcp_install.rs`) writes the client configuration, and `scripts/build-mcpb.sh` packs the macOS and Windows release binaries into `veripii.mcpb` for Claude Desktop, with the folders chosen in the app's settings.

```mermaid
sequenceDiagram
    participant M as Model
    participant C as MCP client
    participant S as veripii mcp

    C->>S: initialize (protocol version), stdin, one JSON message per line
    S-->>C: version, tools capability, instructions
    C->>S: tools/list
    S-->>C: scan_text, scan_file, scan_diff, redact_text, read_redacted_file, the folders named in scan_file
    M->>C: call scan_file with path
    C->>S: tools/call
    Note over S: path resolved and links followed,<br/>refused outside the folders,<br/>scanned like the hook reads a file
    S-->>C: verdict, rule, place, line and column, never the value
    C-->>M: result
    C->>S: prompts/get check_text, picked by the person
    S-->>C: a message with the result only, not the text
    C-->>M: the message
```

## Desktop UI (`desktop/`)

`veripii Desktop` is an optional Tauri v2 GUI in its own isolated Cargo workspace (`desktop/src-tauri/`). It keeps the core CLI and root `Cargo.lock` free of GUI or WebView dependencies. At runtime it locates the local `veripii` binary, spawns `veripii --format jsonl` as a child process, batches JSONL findings from stdout and progress lines from stderr into the WebView, and exposes file/folder pickers, a heatmap, rule search, `veripii.toml` editing, and report exports. Matched values are shown raw by default (`--unsafe-unredacted`). Installers carry the CLI next to the app and record its SHA-256. `release.yml` builds them through `desktop-bundle.yml` (`.dmg`, `.exe`, `.deb`) and, after the CLI release is published, adds them to it with their own Cosign-signed `veripii-desktop-SHA256SUMS.txt`.

```mermaid
sequenceDiagram
    participant U as Person
    participant G as veripii Desktop<br/>Tauri v2 WebView + Rust
    participant V as veripii CLI<br/>--format jsonl

    U->>G: Pick or drop folder, repo, or image .tar
    G->>V: Spawn local child process
    V-->>G: stdout JSONL findings + summary
    V-->>G: stderr live progress + logs
    G-->>U: Throttled heatmap, findings table, inspector
```
