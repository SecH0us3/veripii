#!/usr/bin/env bash
# Builds the installer for this OS into dist/ under a name without a version, so
# releases/latest/download/<name> links stay valid. Usage: package.sh <version>
set -euo pipefail

version="${1:?usage: package.sh <version>}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../.." && pwd)"
bundle_dir="$repo_root/desktop/src-tauri/target/release/bundle"
dist="$repo_root/dist"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) kind=dmg ext=dmg name=veripii-desktop-macos-arm64.dmg exe=veripii ;;
    Linux-x86_64) kind=deb ext=deb name=veripii-desktop-linux-x64.deb exe=veripii ;;
    MINGW*-x86_64 | MSYS*-x86_64) kind=nsis ext=exe name=veripii-desktop-windows-x64-setup.exe exe=veripii.exe ;;
    *) echo "no installer is defined for $(uname -s)-$(uname -m)" >&2 && exit 2 ;;
esac

# Every installer carries the licence texts. CI generates them once and downloads
# them here; a local build makes them itself.
licenses="$repo_root/desktop/src-tauri/licenses"
[ -f "$licenses/THIRD-PARTY-LICENSES-desktop.txt" ] || bash "$script_dir/licenses.sh"

rm -rf "${bundle_dir:?}/$kind"
bash "$script_dir/bundle.sh" --bundles "$kind" \
    --config "{\"version\":\"$version\",\"bundle\":{\"resources\":{\"licenses/\":\"licenses/\"}}}"
installer="$(find "$bundle_dir/$kind" -maxdepth 1 -type f -name "*.$ext" | head -n 1)"
[ -n "$installer" ] || { echo "no .$ext installer was built" >&2 && exit 1; }

# The installed app refuses a scanner that differs from the one hashed at build
# time, so check what actually went into the installer.
case "$kind" in
    dmg)
        hdiutil attach -quiet -nobrowse -readonly -mountpoint "$work/mnt" "$installer"
        mkdir "$work/out"
        cp -R "$work/mnt/"*.app "$work/out/"
        hdiutil detach -quiet "$work/mnt"
        codesign --verify --deep --strict "$work/out/"*.app
        ;;
    deb) dpkg-deb -x "$installer" "$work/out" ;;
    nsis) 7z x -y -o"$work/out" "$installer" >/dev/null ;;
esac
shipped="$(find "$work/out" -type f -name "$exe" | head -n 1)"
built="$(find "$repo_root/desktop/src-tauri/binaries" -type f -name 'veripii-*' | head -n 1)"
cmp "$built" "$shipped" || { echo "the scanner in the installer differs from the hashed one" >&2 && exit 1; }
for file in "$licenses"/*; do
    packed="$(find "$work/out" -type f -path "*/licenses/$(basename "$file")" | head -n 1)"
    [ -n "$packed" ] && cmp -s "$file" "$packed" ||
        { echo "$(basename "$file") is missing from the installer" >&2 && exit 1; }
done

mkdir -p "$dist"
cp "$installer" "$dist/$name"
if command -v sha256sum >/dev/null 2>&1; then
    hash="$(sha256sum <"$dist/$name" | cut -d' ' -f1)"
else
    hash="$(shasum -a 256 <"$dist/$name" | cut -d' ' -f1)"
fi
printf '%s  %s\n' "$hash" "$name" >"$dist/$name.sha256"
echo "$dist/$name"
