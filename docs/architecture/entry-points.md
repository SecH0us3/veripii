# Entry points

[← Architecture](../ARCHITECTURE.md)

Every way of running `veripii` ends in the same scan engine; they differ in the source that feeds it and in what happens with the result.

```mermaid
flowchart LR
    CLI["Developer: veripii scan fs,<br/>scan stdin or a pipe"]
    PRECOMMIT["Developer: pre-commit framework<br/>scan git --mode staged"]
    PREPUSH["Developer: pre-push hook<br/>scan pre-push"]
    AGENT["Developer: Claude Code hook<br/>veripii hook"]
    PRERECEIVE["Git server: pre-receive hook<br/>scan pre-receive"]
    ACTION["CI: GitHub Action<br/>scan ci, PR comment"]
    GITLAB["CI: GitLab template<br/>scan ci, SARIF artifact"]
    GITCMD["CI: any<br/>scan git --base --head<br/>or --all-history"]

    CLI --> FS["FsSource<br/>StdinSource"]
    PRECOMMIT --> GIT["GitDiffSource"]
    ACTION --> CIAUTO["CiAutoSource<br/>range from the CI event"]
    GITLAB --> CIAUTO
    CIAUTO --> GIT
    GITCMD --> GIT
    GITCMD --> HIST["GitHistorySource"]
    PREPUSH --> PUSH["GitPushSource<br/>refs from the hook input"]
    PRERECEIVE --> PUSH
    AGENT --> MEM["Units built in memory<br/>from the agent's event"]

    FS --> ENGINE["ScanEngine"]
    GIT --> ENGINE
    HIST --> ENGINE
    PUSH --> ENGINE
    MEM --> ENGINE

    classDef input stroke:#1f6feb,stroke-width:2px
    classDef hub stroke:#1f6feb,stroke-width:3px
    class CLI,PRECOMMIT,PREPUSH,AGENT,PRERECEIVE,ACTION,GITLAB,GITCMD input
    class ENGINE hub
```

## Commands

| Command | Source | Used by |
| :--- | :--- | :--- |
| `veripii scan fs <path>` | `FsSource`: walks a directory, respects `.gitignore` | Local checks, any CI |
| `veripii scan stdin`, `veripii scan -`, a pipe | `StdinSource` | Shell pipelines |
| `veripii scan git --base A --head B` | `GitDiffSource`: every commit in `A..B` (`--mode commits`), the net diff (`--mode net-diff`) or the index (`--mode staged`) | CI, pre-commit |
| `veripii scan git --all-history` | `GitHistorySource`: every reachable blob once, commit and tag messages | Audits |
| `veripii scan ci` | `CiAutoSource`: reads the PR or MR range from GitHub Actions or GitLab CI, stops with exit code `2` on a shallow clone | GitHub Action, GitLab template |
| `veripii scan pre-push` | `GitPushSource` with the refs Git passes on stdin | `templates/hooks/pre-push`, pre-commit framework |
| `veripii scan pre-receive` | `GitPushSource` for incoming refs on the server | `templates/hooks/pre-receive` |
| `veripii hook` | Units built from the agent's event | Claude Code (`veripii hook install --agent claude`) |
| `veripii rules`, `config`, `models`, `completions` | none: rule lists and self-tests, configuration check, verifier metadata, shell completion | People and CI setup |

Git is read through the `git` command (`CliGitBackend`), not a library: it handles shallow and partial clones, LFS and every pack format. Blobs are read with one `git cat-file --batch` process and each blob is scanned once.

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
    H-->>A: deny on a finding, documents, archives, databases and files over 10 MB are denied
    A->>H: PostToolUse (tool output)
    H-->>A: lines with findings hidden
    A->>M: only what passed
```

If the hook fails or times out, the installed entries ask Claude Code to block (`"onFailure": "block"`). Limits of this approach are listed in the README section "AI Agents".
