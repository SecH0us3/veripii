#!/usr/bin/env bash
# Builds veripii.mcpb, a Claude Desktop extension, from the release archives
# of macOS (Apple silicon) and Windows (x64).
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "Usage: $0 <version-tag> <macos .tar.gz> <windows .zip> <out .mcpb>" >&2
  exit 2
fi

VERSION_TAG="$1"
MAC_ARCHIVE="$2"
WIN_ARCHIVE="$3"
OUT="$4"

VERSION="${VERSION_TAG#v}"
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]; then
  echo "Not a semantic version: ${VERSION_TAG}" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/mac" "${WORK}/win" "${WORK}/bundle/server"

tar -xzf "${MAC_ARCHIVE}" -C "${WORK}/mac"
unzip -q "${WIN_ARCHIVE}" -d "${WORK}/win"

find_one() {
  local found
  found="$(find "$1" -type f -name "$2")"
  if [ "$(printf '%s\n' "${found}" | grep -c .)" -ne 1 ]; then
    echo "Expected exactly one $2 in $1" >&2
    exit 2
  fi
  printf '%s\n' "${found}"
}

cp "$(find_one "${WORK}/mac" veripii)" "${WORK}/bundle/server/veripii"
cp "$(find_one "${WORK}/win" veripii.exe)" "${WORK}/bundle/server/veripii.exe"
chmod 755 "${WORK}/bundle/server/veripii" "${WORK}/bundle/server/veripii.exe"
cp "${ROOT}/LICENSE" "${WORK}/bundle/LICENSE"
cp "$(find_one "${WORK}/mac" THIRD-PARTY-LICENSES.txt)" "${WORK}/bundle/THIRD-PARTY-LICENSES.txt"

python3 -I - "${ROOT}/packaging/mcpb/manifest.json" "${WORK}/bundle/manifest.json" "${VERSION}" <<'PY'
import json, sys
src, dst, version = sys.argv[1:4]
manifest = json.load(open(src))
manifest["version"] = version
with open(dst, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

mkdir -p "$(dirname "${OUT}")"
OUT_ABS="$(cd "$(dirname "${OUT}")" && pwd)/$(basename "${OUT}")"
rm -f "${OUT_ABS}"
(cd "${WORK}/bundle" && zip -q -X -r "${OUT_ABS}" manifest.json LICENSE THIRD-PARTY-LICENSES.txt server)

# The macOS binary must stay executable after the app unpacks it.
if ! zipinfo "${OUT_ABS}" server/veripii | grep -q '^-rwx'; then
  echo "server/veripii lost its executable bit in ${OUT_ABS}" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  DIGEST="$(sha256sum "${OUT_ABS}" | awk '{print $1}')"
else
  DIGEST="$(shasum -a 256 "${OUT_ABS}" | awk '{print $1}')"
fi
printf '%s  %s\n' "${DIGEST}" "$(basename "${OUT_ABS}")" > "${OUT_ABS}.sha256"
echo "Built ${OUT_ABS}"
