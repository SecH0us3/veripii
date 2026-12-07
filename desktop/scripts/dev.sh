#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
desktop_dir="$(cd "$script_dir/.." && pwd)"
repo_root="$(cd "$desktop_dir/.." && pwd)"

if [ "${1:-}" = "--build-cli" ]; then
    echo "Building debug veripii CLI..."
    cargo build --locked --manifest-path "$repo_root/Cargo.toml" --bin veripii
fi

export VERIPII_DEFAULT_TARGET="${VERIPII_DEFAULT_TARGET:-$(pwd)}"
cd "$desktop_dir/src-tauri"
exec cargo run --locked
