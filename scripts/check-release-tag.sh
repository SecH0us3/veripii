#!/usr/bin/env bash
set -euo pipefail

RELEASE_TAG="${RELEASE_TAG:-}"
CARGO_TOML="${CARGO_TOML:-Cargo.toml}"

if [ -z "${RELEASE_TAG}" ]; then
  echo "RELEASE_TAG is required" >&2
  exit 2
fi

if [[ ! "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid release tag format: '${RELEASE_TAG}' (expected vX.Y.Z or vX.Y.Z-suffix)" >&2
  exit 2
fi

if [ ! -f "${CARGO_TOML}" ]; then
  echo "Cargo.toml not found at '${CARGO_TOML}'" >&2
  exit 2
fi

CARGO_VERSION="$(awk '
  /^\[workspace\.package\]/ { in_pkg = 1; next }
  /^\[/ { in_pkg = 0 }
  in_pkg && /^version[[:space:]]*=/ {
    gsub(/^[^"]*"|".*$/, "", $0)
    print $0
    exit
  }
' "${CARGO_TOML}")"

if [ -z "${CARGO_VERSION}" ]; then
  echo "Failed to read [workspace.package] version from ${CARGO_TOML}" >&2
  exit 2
fi

EXPECTED_TAG="v${CARGO_VERSION}"
if [ "${RELEASE_TAG}" != "${EXPECTED_TAG}" ]; then
  echo "Release tag '${RELEASE_TAG}' does not match Cargo.toml version '${CARGO_VERSION}' (expected '${EXPECTED_TAG}')" >&2
  exit 2
fi

if [[ "${RELEASE_TAG}" == *-* ]]; then
  IS_PRERELEASE="true"
else
  IS_PRERELEASE="false"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    printf 'version=%s\n' "${CARGO_VERSION}"
    printf 'tag=%s\n' "${RELEASE_TAG}"
    printf 'is_prerelease=%s\n' "${IS_PRERELEASE}"
  } >> "${GITHUB_OUTPUT}"
fi

printf 'version=%s tag=%s is_prerelease=%s\n' "${CARGO_VERSION}" "${RELEASE_TAG}" "${IS_PRERELEASE}"
