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

# Ship the CLI inside the installer: Tauri wants it named with the target triple.
host="$(rustc -vV | sed -n 's/^host: //p')"
exe=""
case "$host" in *windows*) exe=".exe" ;; esac
mkdir -p "$desktop_dir/src-tauri/binaries"
cp "${CARGO_TARGET_DIR:-$repo_root/target}/release/veripii$exe" \
    "$desktop_dir/src-tauri/binaries/veripii-$host$exe"

# The bundler signs the app ad-hoc (no certificate). Sign the scanner first, the
# same way (under its final name, which gives the default identifier), so that
# the bundler does not change the bytes hashed below.
case "$host" in
    *apple-darwin)
        signing_dir="$(mktemp -d)"
        cp "$desktop_dir/src-tauri/binaries/veripii-$host" "$signing_dir/veripii"
        codesign --force --sign - "$signing_dir/veripii"
        mv "$signing_dir/veripii" "$desktop_dir/src-tauri/binaries/veripii-$host"
        rmdir "$signing_dir"
        ;;
esac

# The app refuses to run a bundled scanner that does not match this hash.
sidecar="$desktop_dir/src-tauri/binaries/veripii-$host$exe"
if command -v sha256sum >/dev/null 2>&1; then
    VERIPII_SIDECAR_SHA256="$(sha256sum <"$sidecar" | cut -d' ' -f1)"
else
    VERIPII_SIDECAR_SHA256="$(shasum -a 256 <"$sidecar" | cut -d' ' -f1)"
fi
export VERIPII_SIDECAR_SHA256

cd "$desktop_dir/src-tauri"
exec cargo tauri build --config tauri.bundle.conf.json "$@"
