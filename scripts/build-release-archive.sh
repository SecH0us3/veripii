#!/usr/bin/env bash
set -euo pipefail

PACKAGE_ONLY=0
if [ "${1:-}" = "--package-only" ]; then
  PACKAGE_ONLY=1
  shift
fi

if [ "$#" -gt 0 ]; then
  echo "Usage: $0 [--package-only]" >&2
  exit 2
fi

# VARIANT=net packages the veripii-net build (`--features net`) as
# veripii-net-<version>-<target> with the binary veripii-net. With
# --package-only it expects target/<target>/release/veripii-net.
VARIANT="${VARIANT:-}"
case "${VARIANT}" in
  "") NAME="veripii"; FEATURES="" ;;
  net) NAME="veripii-net"; FEATURES="--features net" ;;
  *)
    echo "Unsupported VARIANT: ${VARIANT} (expected empty or net)" >&2
    exit 2
    ;;
esac

: "${TARGET:?TARGET is required}"
: "${VERSION_TAG:?VERSION_TAG is required}"

if [ -z "${ARCHIVE_FORMAT:-}" ]; then
  case "${TARGET}" in
    *-windows-*) ARCHIVE_FORMAT="zip" ;;
    *) ARCHIVE_FORMAT="tar.gz" ;;
  esac
fi

case "${ARCHIVE_FORMAT}" in
  tar.gz) EXE="" ;;
  zip) EXE=".exe" ;;
  *)
    echo "Unsupported ARCHIVE_FORMAT: ${ARCHIVE_FORMAT} (expected tar.gz or zip)" >&2
    exit 2
    ;;
esac

BIN_NAME="${NAME}${EXE}"
BIN_PATH="target/${TARGET}/release/${BIN_NAME}"

if [ "${PACKAGE_ONLY}" -eq 0 ]; then
  # shellcheck disable=SC2086 # FEATURES is empty or one flag and its value
  cargo build --release --locked --target "${TARGET}" --bin veripii ${FEATURES}
  if [ "${NAME}" != "veripii" ]; then
    cp "target/${TARGET}/release/veripii${EXE}" "${BIN_PATH}"
  fi
fi
if [ ! -f "${BIN_PATH}" ]; then
  echo "Expected built binary not found: ${BIN_PATH}" >&2
  exit 2
fi

PKG_DIR="${NAME}-${VERSION_TAG}-${TARGET}"
STAGE_DIR="stage/${PKG_DIR}"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}" dist

cp "${BIN_PATH}" "${STAGE_DIR}/"
# THIRD-PARTY-LICENSES.txt comes from scripts/third-party-licenses.sh.
cp LICENSE README.md THIRD-PARTY-LICENSES.txt "${STAGE_DIR}/"

ARCHIVE_NAME="${PKG_DIR}.${ARCHIVE_FORMAT}"
ARCHIVE_PATH="dist/${ARCHIVE_NAME}"
SHA_PATH="${ARCHIVE_PATH}.sha256"
rm -f "${ARCHIVE_PATH}" "${SHA_PATH}"

if [ "${ARCHIVE_FORMAT}" = "tar.gz" ]; then
  tar -czf "${ARCHIVE_PATH}" -C stage "${PKG_DIR}"
else
  PS_BIN=""
  if command -v pwsh >/dev/null 2>&1; then
    PS_BIN="pwsh"
  elif command -v powershell.exe >/dev/null 2>&1; then
    PS_BIN="powershell.exe"
  fi

  if [ -n "${PS_BIN}" ]; then
    SRC_ARG="${STAGE_DIR}"
    OUT_ARG="${ARCHIVE_PATH}"
    if command -v cygpath >/dev/null 2>&1; then
      SRC_ARG="$(cygpath -w "${STAGE_DIR}")"
      OUT_ARG="$(cygpath -w "${ARCHIVE_PATH}")"
    fi
    VERIPII_STAGE_DIR="${SRC_ARG}" \
    VERIPII_ZIP_OUT="${OUT_ARG}" \
      "${PS_BIN}" -NoProfile -Command '$ErrorActionPreference = "Stop"; Compress-Archive -Path $env:VERIPII_STAGE_DIR -DestinationPath $env:VERIPII_ZIP_OUT -Force'
  elif command -v zip >/dev/null 2>&1; then
    (cd stage && zip -rq "../${ARCHIVE_PATH}" "${PKG_DIR}")
  else
    echo "Neither pwsh, powershell.exe, nor zip is available to build ${ARCHIVE_NAME}" >&2
    exit 2
  fi
fi

compute_sha256_lower() {
  local file="$1"
  local digest=""
  if command -v sha256sum >/dev/null 2>&1; then
    digest="$(sha256sum "${file}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    digest="$(shasum -a 256 "${file}" | awk '{print $1}')"
  elif command -v pwsh >/dev/null 2>&1; then
    local f_arg="${file}"
    if command -v cygpath >/dev/null 2>&1; then
      f_arg="$(cygpath -w "${file}")"
    fi
    digest="$(VERIPII_HASH_FILE="${f_arg}" pwsh -NoProfile -Command '$ErrorActionPreference = "Stop"; (Get-FileHash -Algorithm SHA256 -LiteralPath $env:VERIPII_HASH_FILE).Hash')"
  elif command -v powershell.exe >/dev/null 2>&1; then
    local f_arg="${file}"
    if command -v cygpath >/dev/null 2>&1; then
      f_arg="$(cygpath -w "${file}")"
    fi
    digest="$(VERIPII_HASH_FILE="${f_arg}" powershell.exe -NoProfile -Command '$ErrorActionPreference = "Stop"; (Get-FileHash -Algorithm SHA256 -LiteralPath $env:VERIPII_HASH_FILE).Hash')"
  else
    echo "No SHA-256 tool available (tried sha256sum, shasum, pwsh, powershell.exe)" >&2
    return 2
  fi

  digest="$(printf '%s' "${digest}" | tr '[:upper:]' '[:lower:]' | tr -d '\r\n[:space:]')"
  if [[ ! "${digest}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Unexpected SHA-256 digest '${digest}' for ${file}" >&2
    return 2
  fi
  printf '%s\n' "${digest}"
}

HEX_HASH="$(compute_sha256_lower "${ARCHIVE_PATH}")"
printf '%s  %s\n' "${HEX_HASH}" "${ARCHIVE_NAME}" > "${SHA_PATH}"

if [ ! -s "${ARCHIVE_PATH}" ] || [ ! -s "${SHA_PATH}" ]; then
  echo "Release packaging failed to produce non-empty ${ARCHIVE_PATH} and ${SHA_PATH}" >&2
  exit 2
fi
