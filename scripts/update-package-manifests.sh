#!/usr/bin/env bash
set -euo pipefail

unset GITHUB_TOKEN
ORIG_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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

to_abs_path() {
  local p="$1"
  case "${p}" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*) printf '%s' "${p}" ;;
    *) printf '%s/%s' "${ORIG_PWD}" "${p}" ;;
  esac
}

readonly RELEASE_REPO="SecH0us3/veripii"
readonly OIDC_ISSUER="https://token.actions.githubusercontent.com"

usage() {
  echo "Usage: $0 [--out-dir <DIR>] <RELEASE_TAG>" >&2
}

OUT_DIR="${SCRIPT_DIR}/.."
RELEASE_TAG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "--out-dir requires a non-empty directory argument" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --out-dir=*)
      OUT_DIR="${1#--out-dir=}"
      if [ -z "${OUT_DIR}" ]; then
        echo "--out-dir requires a non-empty directory argument" >&2
        exit 2
      fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      if [ -n "${RELEASE_TAG}" ]; then
        echo "Unexpected extra argument: $1" >&2
        usage
        exit 2
      fi
      RELEASE_TAG="$1"
      shift
      ;;
  esac
done

if [ -z "${RELEASE_TAG}" ]; then
  echo "RELEASE_TAG is required (expected stable tag vX.Y.Z)" >&2
  usage
  exit 2
fi

if [[ "${RELEASE_TAG}" == *$'\n'* ]] || [[ "${RELEASE_TAG}" == *$'\r'* ]]; then
  echo "Invalid RELEASE_TAG containing control characters" >&2
  exit 2
fi

if [[ ! "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Refusing non-stable or invalid release tag '${RELEASE_TAG}': only stable tags matching vX.Y.Z are allowed (prereleases are rejected)." >&2
  exit 2
fi

OUT_DIR="$(to_abs_path "${OUT_DIR}")"
VERSION="${RELEASE_TAG#v}"

if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required to verify SHA256SUMS.txt before updating manifests" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)" || { echo "Failed to create temporary directory" >&2; exit 2; }
trap 'rm -rf "${TMP_DIR}"' EXIT
cd "${TMP_DIR}" || { echo "Failed to enter temporary directory" >&2; exit 2; }

readonly RELEASE_BASE_URL="https://github.com/${RELEASE_REPO}/releases/download/${RELEASE_TAG}"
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

EXPECTED_IDENTITY="https://github.com/${RELEASE_REPO}/.github/workflows/release.yml@refs/tags/${RELEASE_TAG}"
cosign verify-blob \
  --bundle "${BUNDLE_FILE}" \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity "${EXPECTED_IDENTITY}" \
  "${SUMS_FILE}" >&2 || {
  echo "Cosign signature verification failed for ${RELEASE_TAG}" >&2
  exit 2
}

lookup_sha256() {
  local archive="$1"
  local raw
  raw="$(tr -d '\r' < "${SUMS_FILE}" | awk -v f="${archive}" 'NF >= 2 && $2 == f { print $1; exit }')"
  raw="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "${raw}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Missing or invalid SHA-256 entry for '${archive}' in verified SHA256SUMS.txt" >&2
    return 2
  fi
  printf '%s' "${raw}"
}

DARWIN_ARM64_ARCHIVE="veripii-${RELEASE_TAG}-aarch64-apple-darwin.tar.gz"
LINUX_X64_ARCHIVE="veripii-${RELEASE_TAG}-x86_64-unknown-linux-musl.tar.gz"
LINUX_ARM64_ARCHIVE="veripii-${RELEASE_TAG}-aarch64-unknown-linux-musl.tar.gz"
WIN_X64_ARCHIVE="veripii-${RELEASE_TAG}-x86_64-pc-windows-msvc.zip"

DARWIN_ARM64_SHA="$(lookup_sha256 "${DARWIN_ARM64_ARCHIVE}")" || exit 2
LINUX_X64_SHA="$(lookup_sha256 "${LINUX_X64_ARCHIVE}")" || exit 2
LINUX_ARM64_SHA="$(lookup_sha256 "${LINUX_ARM64_ARCHIVE}")" || exit 2
WIN_X64_SHA="$(lookup_sha256 "${WIN_X64_ARCHIVE}")" || exit 2

FORMULA_TMP="${TMP_DIR}/veripii.rb"
SCOOP_TMP="${TMP_DIR}/veripii.json"

cat > "${FORMULA_TMP}" <<EOF
class Veripii < Formula
  desc "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines"
  homepage "https://github.com/${RELEASE_REPO}"
  # macOS archive; on_linux overrides it. It is not inside on_arm because "brew tap" also loads
  # a trusted formula as Intel macOS and rejects it without a URL.
  url "${RELEASE_BASE_URL}/${DARWIN_ARM64_ARCHIVE}"
  sha256 "${DARWIN_ARM64_SHA}"
  license "Apache-2.0"

  # Intel macOS (x86_64-apple-darwin) binaries are not published; only Apple Silicon is supported on macOS.
  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    on_arm do
      url "${RELEASE_BASE_URL}/${LINUX_ARM64_ARCHIVE}"
      sha256 "${LINUX_ARM64_SHA}"
    end

    on_intel do
      url "${RELEASE_BASE_URL}/${LINUX_X64_ARCHIVE}"
      sha256 "${LINUX_X64_SHA}"
    end
  end

  def install
    bin.install "veripii"
  end

  test do
    assert_match "veripii #{version}", shell_output("#{bin}/veripii --version")
  end
end
EOF

cat > "${SCOOP_TMP}" <<EOF
{
  "version": "${VERSION}",
  "description": "Autonomous offline PII/PCI scanner for Git & CI/CD pipelines",
  "homepage": "https://github.com/${RELEASE_REPO}",
  "license": "Apache-2.0",
  "notes": [
    "Only 64-bit x86_64 Windows is supported (Windows on ARM is not supported)."
  ],
  "architecture": {
    "64bit": {
      "url": "${RELEASE_BASE_URL}/${WIN_X64_ARCHIVE}",
      "hash": "${WIN_X64_SHA}",
      "extract_dir": "veripii-${RELEASE_TAG}-x86_64-pc-windows-msvc"
    }
  },
  "bin": "veripii.exe"
}
EOF

mkdir -p "${OUT_DIR}/Formula" "${OUT_DIR}/bucket" || {
  echo "Failed to create manifest output directories in ${OUT_DIR}" >&2
  exit 2
}

cp "${FORMULA_TMP}" "${OUT_DIR}/Formula/.veripii.rb.tmp.$$" && mv "${OUT_DIR}/Formula/.veripii.rb.tmp.$$" "${OUT_DIR}/Formula/veripii.rb"
cp "${SCOOP_TMP}" "${OUT_DIR}/bucket/.veripii.json.tmp.$$" && mv "${OUT_DIR}/bucket/.veripii.json.tmp.$$" "${OUT_DIR}/bucket/veripii.json"

echo "Updated ${OUT_DIR}/Formula/veripii.rb and ${OUT_DIR}/bucket/veripii.json for ${RELEASE_TAG}"
