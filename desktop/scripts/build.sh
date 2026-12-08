#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
desktop_dir="$(cd "$script_dir/.." && pwd)"
repo_root="$(cd "$desktop_dir/.." && pwd)"

# The desktop tests run against the real CLI.
cargo build --locked --manifest-path "$repo_root/Cargo.toml" --bin veripii

cd "$desktop_dir/src-tauri"
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
