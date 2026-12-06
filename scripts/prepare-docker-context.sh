#!/usr/bin/env bash
# Verifies packaged musl archives and lays out <OUT_DIR>/<arch>/veripii for Dockerfile.release.
set -euo pipefail

: "${VERSION_TAG:?VERSION_TAG is required}"
DIST_DIR="${DIST_DIR:-dist}"
OUT_DIR="${OUT_DIR:-docker-context}"
ARCHES="${ARCHES:-amd64 arm64}"

if [[ ! "${VERSION_TAG}" =~ ^[0-9A-Za-z][0-9A-Za-z.-]*$ ]]; then
  echo "Invalid VERSION_TAG: '${VERSION_TAG}'" >&2
  exit 2
fi
if [ -e "${OUT_DIR}" ]; then
  echo "Output directory already exists: ${OUT_DIR}" >&2
  exit 2
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | awk '{print $1}'
  else
    shasum -a 256 < "$1" | awk '{print $1}'
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

for arch in ${ARCHES}; do
  case "${arch}" in
    amd64) target="x86_64-unknown-linux-musl"; machine="3e00" ;;
    arm64) target="aarch64-unknown-linux-musl"; machine="b700" ;;
    *) echo "Unsupported architecture: ${arch}" >&2; exit 2 ;;
  esac

  pkg="veripii-${VERSION_TAG}-${target}"
  archive="${DIST_DIR}/${pkg}.tar.gz"
  for file in "${archive}" "${archive}.sha256"; do
    [ -f "${file}" ] || { echo "Missing ${file}" >&2; exit 2; }
  done

  expected="$(awk -v f="${pkg}.tar.gz" 'NF == 2 && $2 == f { print $1; exit }' "${archive}.sha256")"
  if [ -z "${expected}" ] || [ "${expected}" != "$(sha256_of "${archive}")" ]; then
    echo "SHA-256 mismatch for ${archive}" >&2
    exit 2
  fi

  mkdir "${TMP_DIR}/${arch}"
  tar -xzf - -C "${TMP_DIR}/${arch}" "${pkg}/veripii" "${pkg}/LICENSE" "${pkg}/THIRD-PARTY-LICENSES.txt" < "${archive}" || {
    echo "Failed to extract ${pkg}/veripii and its licences" >&2
    exit 2
  }
  bin="${TMP_DIR}/${arch}/${pkg}/veripii"
  if [ ! -f "${bin}" ] || [ -L "${bin}" ]; then
    echo "${pkg}/veripii is not a regular file" >&2
    exit 2
  fi

  # ELF magic (bytes 0-3) and e_machine (bytes 18-19, little-endian).
  magic="$(od -An -tx1 -N4 "${bin}" | tr -d '[:space:]')"
  actual_machine="$(od -An -tx1 -j18 -N2 "${bin}" | tr -d '[:space:]')"
  if [ "${magic}" != "7f454c46" ] || [ "${actual_machine}" != "${machine}" ]; then
    echo "${pkg}/veripii is not a Linux ${arch} binary" >&2
    exit 2
  fi
done

for arch in ${ARCHES}; do
  mkdir -p "${OUT_DIR}/${arch}"
  cp "${TMP_DIR}/${arch}"/veripii-*/veripii "${OUT_DIR}/${arch}/veripii"
  chmod 0755 "${OUT_DIR}/${arch}/veripii"
done
# The licences are the same in every archive; the image keeps them in
# /usr/share/doc/veripii.
mkdir -p "${OUT_DIR}/doc"
first="${ARCHES%% *}"
cp "${TMP_DIR}/${first}"/veripii-*/LICENSE "${TMP_DIR}/${first}"/veripii-*/THIRD-PARTY-LICENSES.txt "${OUT_DIR}/doc/"
