#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
desktop_dir="$(cd "$script_dir/.." && pwd)"
repo_root="$(cd "$desktop_dir/.." && pwd)"

echo "Building release veripii CLI..."
cargo build --release --locked --manifest-path "$repo_root/Cargo.toml" --bin veripii

if ! command -v cargo-tauri >/dev/null 2>&1 && ! cargo tauri --version >/dev/null 2>&1; then
    echo "cargo-tauri is not installed." >&2
    echo "Install it with: cargo install tauri-cli --version '^2'" >&2
    exit 1
fi

cd "$desktop_dir/src-tauri"
exec cargo tauri build
