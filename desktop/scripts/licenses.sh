#!/usr/bin/env bash
# Writes the licence files that go into the installers to
# desktop/src-tauri/licenses/. Needs cargo-about, named by CARGO_ABOUT or found
# on PATH.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$repo_root/desktop/src-tauri/licenses"
about="${CARGO_ABOUT:-cargo-about}"

mkdir -p "$out"
CARGO_ABOUT="$about" bash "$repo_root/scripts/third-party-licenses.sh" "$out/THIRD-PARTY-LICENSES-scanner.txt"
"$about" generate --locked --fail \
    --manifest-path "$repo_root/desktop/src-tauri/Cargo.toml" \
    --config "$repo_root/desktop/about.toml" \
    "$repo_root/desktop/about.hbs" -o "$out/THIRD-PARTY-LICENSES-desktop.txt"
cp "$repo_root/LICENSE" "$out/LICENSE"

for needle in "tauri " "cssparser " "Mozilla Public License" "MIT License"; do
    grep -q "$needle" "$out/THIRD-PARTY-LICENSES-desktop.txt" ||
        { echo "the desktop licence list does not mention '$needle'" >&2 && exit 2; }
done
