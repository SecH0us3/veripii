# veripii Desktop

Optional cross-platform desktop UI for [`veripii`](../README.md), built with **Tauri v2** and vanilla HTML/CSS/JS.

`veripii Desktop` is isolated in `desktop/` with its own Cargo `[workspace]` (`desktop/src-tauri/Cargo.toml`) so the core `veripii` CLI remains small, zero-network by default, and free of GUI/WebView dependencies.

## Features

- **100% Offline:** Spawns the local `veripii --format jsonl` binary with zero network requests and zero cloud AI calls.
- **All Scan Modes:** Filesystem/archives (`scan fs`), Git full history or commit range (`scan git`), and saved container images (`scan image --input`).
- **Live Telemetry & Heatmap:** Throttled real-time UI refresh (`150 ms` to `10 s`), category distribution, file-by-category heatmap, and `YYYY-MM-DD` commit progress indicator during Git history audits.
- **Filename-First Findings & Inspector:** Searchable findings table with a right-hand detail inspector (`Show in Folder`, `Copy Path`, `Ignore in veripii.toml`). Files from the scanned folder are only revealed, never opened.
- **Drag & Drop, Rules Catalog & Exports:** Drop a folder/file/tar anywhere to auto-detect the scan mode, browse all built-in rules, copy the equivalent CLI command, or export Markdown/CSV/JSON reports.
- **Raw Values Shown by Default:** `--unsafe-unredacted` is on, so you can see what was found. This is a deliberate difference from the CLI. The JSON report, the Unique Values list and CSV, and the copied CLI command contain raw values; the Markdown and CSV findings reports do not.

## Binary Auto-Discovery Order

On startup, `veripii Desktop` locates the `veripii` CLI binary in this order (and lets you override it in **Advanced Options**):

1. `VERIPII_BIN` environment variable (if set and points to a file)
2. Sibling `veripii` / `veripii.exe` next to the desktop executable (installers ship it there)
3. Repo `target/release/veripii` or `target/debug/veripii` (debug builds only)
4. `veripii` on `PATH`

The first candidate that answers `--version` is used. The current directory is never searched.

## Prerequisites

- **Rust** toolchain (`1.100.1+`)
- **macOS:** Xcode Command Line Tools
- **Windows:** Microsoft Edge WebView2 Runtime + MSVC Build Tools
- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libxdo-dev libssl-dev
  ```

## Scripts

```bash
# Run in development mode (add --build-cli to build debug veripii first)
bash desktop/scripts/dev.sh --build-cli

# CLI build, then desktop format, Clippy, tests, and release binary build
bash desktop/scripts/build.sh

# Build native installer bundles (.app/.dmg, .msi/.exe, .AppImage/.deb)
# Requires: cargo install tauri-cli --version '^2'
bash desktop/scripts/bundle.sh
```
