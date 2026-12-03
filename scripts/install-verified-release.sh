#!/usr/bin/env bash
set -euo pipefail

unset GITHUB_TOKEN
ORIG_PWD="$(pwd)"

sanitize_path() {
  local cleaned=""
  local entry
  local -a entries
  IFS=':' read -r -a entries <<< "${PATH:-}"
  for entry in "${entries[@]}"; do
    case "${entry}" in
      /*|[A-Za-z]:/*|[A-Za-z]:\\*)
        cleaned="${cleaned:+${cleaned}:}${entry}"
        ;;
    esac
  done
  export PATH="${cleaned}"
}
sanitize_path

readonly RELEASE_REPO="SecH0us3/veripii"
readonly OIDC_ISSUER="https://token.actions.githubusercontent.com"

INPUT_VERSION="${INPUT_VERSION:-}"
INSTALL_DIR="${INSTALL_DIR:-}"

if [ -z "${INPUT_VERSION}" ]; then
  echo "INPUT_VERSION is required" >&2
  exit 2
fi
if [ -z "${INSTALL_DIR}" ]; then
  echo "INSTALL_DIR is required" >&2
  exit 2
fi
case "${INSTALL_DIR}" in
  /*|[A-Za-z]:/*|[A-Za-z]:\\*) ;;
  *) INSTALL_DIR="${ORIG_PWD}/${INSTALL_DIR}" ;;
esac

if [[ ! "${INPUT_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid INPUT_VERSION format: '${INPUT_VERSION}' (expected vX.Y.Z or vX.Y.Z-suffix)" >&2
  exit 2
fi

readonly RELEASE_BASE_URL="https://github.com/${RELEASE_REPO}/releases/download/${INPUT_VERSION}"

OS_RAW="${RUNNER_OS:-$(uname -s 2>/dev/null || echo unknown)}"
ARCH_RAW="${RUNNER_ARCH:-$(uname -m 2>/dev/null || echo unknown)}"

OS_NORM="$(printf '%s' "${OS_RAW}" | tr '[:upper:]' '[:lower:]')"
ARCH_NORM="$(printf '%s' "${ARCH_RAW}" | tr '[:upper:]' '[:lower:]')"

TMP_DIR="$(mktemp -d)" || { echo "Failed to create temporary directory" >&2; exit 2; }
trap 'rm -rf "${TMP_DIR}"' EXIT
cd "${TMP_DIR}" || { echo "Failed to enter temporary directory" >&2; exit 2; }

SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"
BUNDLE_FILE="${TMP_DIR}/SHA256SUMS.txt.sigstore.json"

curl -q -sSfL -o "${SUMS_FILE}" "${RELEASE_BASE_URL}/SHA256SUMS.txt" || {
  echo "Failed to download SHA256SUMS.txt from ${RELEASE_BASE_URL}" >&2
  exit 2
}
curl -q -sSfL -o "${BUNDLE_FILE}" "${RELEASE_BASE_URL}/SHA256SUMS.txt.sigstore.json" || {
  echo "Failed to download SHA256SUMS.txt.sigstore.json from ${RELEASE_BASE_URL}" >&2
  exit 2
}

EXPECTED_IDENTITY="https://github.com/${RELEASE_REPO}/.github/workflows/release.yml@refs/tags/${INPUT_VERSION}"

cosign verify-blob \
  --bundle "${BUNDLE_FILE}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity "${EXPECTED_IDENTITY}" \
  "${SUMS_FILE}" >&2 || {
  echo "Cosign signature verification failed for ${INPUT_VERSION}" >&2
  exit 2
}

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
    elif [ -f /etc/alpine-release ]; then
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
curl -q -sSfL -o "${ARCHIVE_PATH}" "${RELEASE_BASE_URL}/${ARCHIVE}" || {
  echo "Failed to download ${ARCHIVE} from ${RELEASE_BASE_URL}" >&2
  exit 2
}

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')" || {
    echo "Failed to compute SHA-256 checksum for ${ARCHIVE}" >&2
    exit 2
  }
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${ARCHIVE_PATH}" | awk '{print $1}')" || {
    echo "Failed to compute SHA-256 checksum for ${ARCHIVE}" >&2
    exit 2
  }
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

mkdir -p "${INSTALL_DIR}" || { echo "Failed to create ${INSTALL_DIR}" >&2; exit 2; }
if [ "${EXT}" = "tar.gz" ]; then
  tar -xzf "${ARCHIVE_PATH}" -C "${TMP_DIR}" || {
    echo "Failed to extract ${ARCHIVE}" >&2
    exit 2
  }
else
  if command -v powershell.exe >/dev/null 2>&1; then
    WIN_ARCHIVE_PATH="${ARCHIVE_PATH}"
    WIN_TMP_DIR="${TMP_DIR}"
    if command -v cygpath >/dev/null 2>&1; then
      WIN_ARCHIVE_PATH="$(cygpath -w "${ARCHIVE_PATH}")"
      WIN_TMP_DIR="$(cygpath -w "${TMP_DIR}")"
    fi
    VERIPII_ZIP_SRC="${WIN_ARCHIVE_PATH}" \
    VERIPII_ZIP_DST="${WIN_TMP_DIR}" \
      powershell.exe -NoProfile -Command '$ErrorActionPreference = "Stop"; Expand-Archive -LiteralPath $env:VERIPII_ZIP_SRC -DestinationPath $env:VERIPII_ZIP_DST -Force' || {
        echo "Failed to extract ${ARCHIVE}" >&2
        exit 2
      }
  elif command -v unzip >/dev/null 2>&1; then
    unzip -q "${ARCHIVE_PATH}" -d "${TMP_DIR}" || {
      echo "Failed to extract ${ARCHIVE}" >&2
      exit 2
    }
  elif command -v pwsh >/dev/null 2>&1; then
    VERIPII_ZIP_SRC="${ARCHIVE_PATH}" \
    VERIPII_ZIP_DST="${TMP_DIR}" \
      pwsh -NoProfile -Command '$ErrorActionPreference = "Stop"; Expand-Archive -LiteralPath $env:VERIPII_ZIP_SRC -DestinationPath $env:VERIPII_ZIP_DST -Force' || {
        echo "Failed to extract ${ARCHIVE}" >&2
        exit 2
      }
  else
    echo "Neither powershell.exe, unzip, nor pwsh is available to extract ${ARCHIVE}" >&2
    exit 2
  fi
fi

PKG_DIR="${ARCHIVE%.${EXT}}"
EXTRACTED_BIN="${TMP_DIR}/${PKG_DIR}/${BIN_NAME}"
if [ ! -f "${EXTRACTED_BIN}" ]; then
  echo "Expected binary '${BIN_NAME}' not found inside ${ARCHIVE}" >&2
  exit 2
fi

DEST_BIN="${INSTALL_DIR}/${BIN_NAME}"
cp "${EXTRACTED_BIN}" "${DEST_BIN}" || { echo "Failed to install ${BIN_NAME}" >&2; exit 2; }
chmod +x "${DEST_BIN}" || { echo "Failed to chmod ${DEST_BIN}" >&2; exit 2; }
printf '%s\n' "${DEST_BIN}"
