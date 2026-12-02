#!/usr/bin/env bash
set -euo pipefail

: "${INPUT_VERSION:?INPUT_VERSION is required}"
: "${INSTALL_DIR:?INSTALL_DIR is required}"

VERIPII_RELEASE_REPO="${VERIPII_RELEASE_REPO:-SecH0us3/veripii}"
VERIPII_RELEASE_BASE_URL="${VERIPII_RELEASE_BASE_URL:-https://github.com/${VERIPII_RELEASE_REPO}/releases/download/${INPUT_VERSION}}"

OS_RAW="${OVERRIDE_OS:-${RUNNER_OS:-$(uname -s)}}"
ARCH_RAW="${OVERRIDE_ARCH:-${RUNNER_ARCH:-$(uname -m)}}"

OS_NORM="$(printf '%s' "${OS_RAW}" | tr '[:upper:]' '[:lower:]')"
ARCH_NORM="$(printf '%s' "${ARCH_RAW}" | tr '[:upper:]' '[:lower:]')"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"
BUNDLE_FILE="${TMP_DIR}/SHA256SUMS.txt.sigstore.json"

curl -sSfL -o "${SUMS_FILE}" "${VERIPII_RELEASE_BASE_URL}/SHA256SUMS.txt"
curl -sSfL -o "${BUNDLE_FILE}" "${VERIPII_RELEASE_BASE_URL}/SHA256SUMS.txt.sigstore.json"

EXPECTED_IDENTITY="https://github.com/${VERIPII_RELEASE_REPO}/.github/workflows/release.yml@refs/tags/${INPUT_VERSION}"

cosign verify-blob \
  --bundle "${BUNDLE_FILE}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "${EXPECTED_IDENTITY}" \
  "${SUMS_FILE}" >&2

lookup_checksum() {
  local target_file="$1"
  awk -v f="${target_file}" 'NF >= 2 && $2 == f { print $1; exit }' "${SUMS_FILE}"
}

EXT="tar.gz"
BIN_NAME="veripii"

case "${OS_NORM}" in
  linux)
    case "${ARCH_NORM}" in
      x86_64|amd64|x64)
        MUSL_ARCHIVE="veripii-${INPUT_VERSION}-x86_64-unknown-linux-musl.tar.gz"
        GNU_ARCHIVE="veripii-${INPUT_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
        ;;
      aarch64|arm64)
        MUSL_ARCHIVE="veripii-${INPUT_VERSION}-aarch64-unknown-linux-musl.tar.gz"
        GNU_ARCHIVE="veripii-${INPUT_VERSION}-aarch64-unknown-linux-gnu.tar.gz"
        ;;
      *)
        echo "Unsupported Linux architecture: ${ARCH_RAW}" >&2
        exit 2
        ;;
    esac
    if [ -n "$(lookup_checksum "${MUSL_ARCHIVE}")" ]; then
      ARCHIVE="${MUSL_ARCHIVE}"
    elif [ -f /etc/alpine-release ] && [ -z "${OVERRIDE_OS:-}" ]; then
      echo "Alpine Linux requires musl release archive (${MUSL_ARCHIVE}), which is missing from SHA256SUMS.txt" >&2
      exit 2
    else
      ARCHIVE="${GNU_ARCHIVE}"
    fi
    ;;
  macos|darwin)
    case "${ARCH_NORM}" in
      aarch64|arm64)
        ARCHIVE="veripii-${INPUT_VERSION}-aarch64-apple-darwin.tar.gz"
        ;;
      *)
        echo "Unsupported macOS architecture: ${ARCH_RAW} (Intel macOS binaries are not published)" >&2
        exit 2
        ;;
    esac
    ;;
  windows|mingw*|msys*|cygwin*)
    EXT="zip"
    BIN_NAME="veripii.exe"
    case "${ARCH_NORM}" in
      x86_64|amd64|x64)
        ARCHIVE="veripii-${INPUT_VERSION}-x86_64-pc-windows-msvc.zip"
        ;;
      aarch64|arm64)
        ARCHIVE="veripii-${INPUT_VERSION}-aarch64-pc-windows-msvc.zip"
        ;;
      *)
        echo "Unsupported Windows architecture: ${ARCH_RAW}" >&2
        exit 2
        ;;
    esac
    ;;
  *)
    echo "Unsupported operating system: ${OS_RAW}" >&2
    exit 2
    ;;
esac

EXPECTED_SHA="$(lookup_checksum "${ARCHIVE}")"
if [ -z "${EXPECTED_SHA}" ]; then
  echo "Release archive '${ARCHIVE}' is missing from verified SHA256SUMS.txt" >&2
  exit 2
fi

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
curl -sSfL -o "${ARCHIVE_PATH}" "${VERIPII_RELEASE_BASE_URL}/${ARCHIVE}"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${ARCHIVE_PATH}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum is available" >&2
  exit 2
fi

EXPECTED_LOWER="$(printf '%s' "${EXPECTED_SHA}" | tr '[:upper:]' '[:lower:]')"
ACTUAL_LOWER="$(printf '%s' "${ACTUAL_SHA}" | tr '[:upper:]' '[:lower:]')"
if [ "${ACTUAL_LOWER}" != "${EXPECTED_LOWER}" ]; then
  echo "SHA-256 checksum mismatch for ${ARCHIVE}: expected ${EXPECTED_LOWER}, got ${ACTUAL_LOWER}" >&2
  exit 2
fi

mkdir -p "${INSTALL_DIR}"
if [ "${EXT}" = "tar.gz" ]; then
  tar -xzf "${ARCHIVE_PATH}" -C "${TMP_DIR}"
else
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "${ARCHIVE_PATH}" -d "${TMP_DIR}"
  else
    powershell.exe -NoProfile -Command "Expand-Archive -LiteralPath '${ARCHIVE_PATH}' -DestinationPath '${TMP_DIR}' -Force"
  fi
fi

PKG_DIR="${ARCHIVE%.${EXT}}"
EXTRACTED_BIN="${TMP_DIR}/${PKG_DIR}/${BIN_NAME}"
if [ ! -f "${EXTRACTED_BIN}" ]; then
  echo "Expected binary '${BIN_NAME}' not found inside ${ARCHIVE}" >&2
  exit 2
fi

DEST_BIN="${INSTALL_DIR}/${BIN_NAME}"
cp "${EXTRACTED_BIN}" "${DEST_BIN}"
chmod +x "${DEST_BIN}"
printf '%s\n' "${DEST_BIN}"
