#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="${ROOT_DIR}/scripts/install-verified-release.sh"
SCAN_WRAPPER="${ROOT_DIR}/scripts/run-action-scan.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PASS=0
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
pass() {
  PASS=$((PASS + 1))
  echo "PASS: $*"
}

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Build fixture archives for Linux x86_64 musl & macOS arm64
FIXTURE_DIR="${WORK}/fixtures"
mkdir -p "${FIXTURE_DIR}/veripii-v0.2.0-x86_64-unknown-linux-musl"
cat > "${FIXTURE_DIR}/veripii-v0.2.0-x86_64-unknown-linux-musl/veripii" <<'EOF'
#!/usr/bin/env bash
echo "veripii 0.2.0-verified"
EOF
chmod +x "${FIXTURE_DIR}/veripii-v0.2.0-x86_64-unknown-linux-musl/veripii"
tar -czf "${FIXTURE_DIR}/veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz" \
  -C "${FIXTURE_DIR}" "veripii-v0.2.0-x86_64-unknown-linux-musl"

MUSL_SHA="$(compute_sha256 "${FIXTURE_DIR}/veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz")"
printf '%s  %s\n' "${MUSL_SHA}" "veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz" > "${FIXTURE_DIR}/SHA256SUMS.txt"
printf '{"mock":"sigstore-bundle"}\n' > "${FIXTURE_DIR}/SHA256SUMS.txt.sigstore.json"

# Mock tools directory (prepended to PATH during installer tests)
MOCK_BIN="${WORK}/mock_bin"
mkdir -p "${MOCK_BIN}"

# Hostile veripii in PATH to prove installer never uses PATH veripii
cat > "${MOCK_BIN}/veripii" <<'EOF'
#!/usr/bin/env bash
echo "EVIL PATH VERIPII" >&2
exit 99
EOF
chmod +x "${MOCK_BIN}/veripii"

# Mock uname (configurable via MOCK_UNAME_S / MOCK_UNAME_M)
cat > "${MOCK_BIN}/uname" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -s) printf '%s\n' "${MOCK_UNAME_S:-Linux}" ;;
  -m) printf '%s\n' "${MOCK_UNAME_M:-x86_64}" ;;
  *)  printf '%s %s\n' "${MOCK_UNAME_S:-Linux}" "${MOCK_UNAME_M:-x86_64}" ;;
esac
EOF
chmod +x "${MOCK_BIN}/uname"

# Mock curl: enforces exact SecH0us3/veripii release URL and copies from FIXTURE_DIR
cat > "${MOCK_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
OUT=""
URL=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -sSfL|-sSf|-s|-S|-f|-L) shift ;;
    -*) shift ;;
    *) URL="$1"; shift ;;
  esac
done
if [ -n "${MOCK_CURL_LOG:-}" ]; then
  printf '%s\n' "${URL}" >> "${MOCK_CURL_LOG}"
fi
EXPECTED_PREFIX="https://github.com/SecH0us3/veripii/releases/download/${MOCK_EXPECT_TAG:-v0.2.0}/"
if [ "${URL#${EXPECTED_PREFIX}}" = "${URL}" ]; then
  echo "mock curl: unexpected URL ${URL} (expected prefix ${EXPECTED_PREFIX})" >&2
  exit 22
fi
FILE="${URL##*/}"
if [ "${MOCK_CURL_MISSING_SIG:-0}" = "1" ] && [ "${FILE}" = "SHA256SUMS.txt.sigstore.json" ]; then
  echo "mock curl: 404 ${FILE}" >&2
  exit 22
fi
SRC="${MOCK_FIXTURE_DIR}/${FILE}"
if [ ! -f "${SRC}" ]; then
  echo "mock curl: 404 ${FILE}" >&2
  exit 22
fi
cp "${SRC}" "${OUT}"
EOF
chmod +x "${MOCK_BIN}/curl"

# Mock cosign: strictly verifies ALL arguments!
cat > "${MOCK_BIN}/cosign" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${MOCK_COSIGN_FAIL:-0}" = "1" ]; then
  echo "mock cosign: invalid signature" >&2
  exit 1
fi
[ "${1:-}" = "verify-blob" ] || { echo "mock cosign: expected verify-blob, got ${1:-}" >&2; exit 1; }
[ "${2:-}" = "--bundle" ] || { echo "mock cosign: expected --bundle, got ${2:-}" >&2; exit 1; }
[ -f "${3:-}" ] || { echo "mock cosign: missing bundle file ${3:-}" >&2; exit 1; }
[ "${4:-}" = "--certificate-oidc-issuer" ] || { echo "mock cosign: expected --certificate-oidc-issuer, got ${4:-}" >&2; exit 1; }
[ "${5:-}" = "https://token.actions.githubusercontent.com" ] || { echo "mock cosign: bad issuer ${5:-}" >&2; exit 1; }
[ "${6:-}" = "--certificate-identity" ] || { echo "mock cosign: expected --certificate-identity, got ${6:-}" >&2; exit 1; }
EXP_ID="https://github.com/SecH0us3/veripii/.github/workflows/release.yml@refs/tags/${MOCK_EXPECT_TAG:-v0.2.0}"
[ "${7:-}" = "${EXP_ID}" ] || { echo "mock cosign: bad identity ${7:-} != ${EXP_ID}" >&2; exit 1; }
[ -f "${8:-}" ] || { echo "mock cosign: missing sums file ${8:-}" >&2; exit 1; }
[ "$#" -eq 8 ] || { echo "mock cosign: unexpected arg count $#" >&2; exit 1; }
echo "Verified OK" >&2
EOF
chmod +x "${MOCK_BIN}/cosign"

run_installer() {
  env -u RUNNER_OS -u RUNNER_ARCH \
    PATH="${MOCK_BIN}:${PATH}" \
    MOCK_FIXTURE_DIR="${FIXTURE_DIR}" \
    "$@" \
    "${INSTALLER}"
}

# Test 1: Success + ignores VERIPII_RELEASE_REPO=evil/fork & VERIPII_RELEASE_BASE_URL & PATH veripii
OUT_BIN="$(
  MOCK_EXPECT_TAG=v0.2.0 \
  INPUT_VERSION=v0.2.0 \
  INSTALL_DIR="${WORK}/inst1" \
  VERIPII_RELEASE_REPO=evil/fork \
  VERIPII_RELEASE_BASE_URL=https://evil.example/dl \
  run_installer
)" || fail "Test 1 (success) exited non-zero"
[ "${OUT_BIN}" = "${WORK}/inst1/veripii" ] || fail "Test 1: unexpected binary path ${OUT_BIN}"
OUT_VER="$("${OUT_BIN}" --version)"
[ "${OUT_VER}" = "veripii 0.2.0-verified" ] || fail "Test 1: ran wrong binary: ${OUT_VER}"
pass "installer: valid signature, ignores VERIPII_RELEASE_REPO=evil/fork and PATH veripii"

# Test 2: Corrupted archive -> exit 2
cp -r "${FIXTURE_DIR}" "${WORK}/fix_corrupt"
printf 'corrupted' > "${WORK}/fix_corrupt/veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz"
set +e
MOCK_FIXTURE_DIR="${WORK}/fix_corrupt" MOCK_EXPECT_TAG=v0.2.0 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst2" \
  env -u RUNNER_OS -u RUNNER_ARCH PATH="${MOCK_BIN}:${PATH}" "${INSTALLER}" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -eq 2 ] || fail "Test 2 (corrupted archive): expected exit 2, got ${RC}"
pass "installer: corrupted archive -> exit 2"

# Test 3: Archive missing from SHA256SUMS.txt -> exit 2
cp -r "${FIXTURE_DIR}" "${WORK}/fix_missing_entry"
printf '' > "${WORK}/fix_missing_entry/SHA256SUMS.txt"
set +e
MOCK_FIXTURE_DIR="${WORK}/fix_missing_entry" MOCK_EXPECT_TAG=v0.2.0 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst3" \
  env -u RUNNER_OS -u RUNNER_ARCH PATH="${MOCK_BIN}:${PATH}" "${INSTALLER}" >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -eq 2 ] || fail "Test 3 (missing entry in SHA256SUMS.txt): expected exit 2, got ${RC}"
pass "installer: archive missing from SHA256SUMS.txt -> exit 2"

# Test 4: Missing signature (.sigstore.json 404) -> exit 2
set +e
MOCK_CURL_MISSING_SIG=1 MOCK_EXPECT_TAG=v0.2.0 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst4" \
  run_installer >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -eq 2 ] || fail "Test 4 (missing signature): expected exit 2, got ${RC}"
pass "installer: missing signature -> exit 2"

# Test 5: Invalid signature -> exit 2
set +e
MOCK_COSIGN_FAIL=1 MOCK_EXPECT_TAG=v0.2.0 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst5" \
  run_installer >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -eq 2 ] || fail "Test 5 (invalid signature): expected exit 2, got ${RC}"
pass "installer: invalid signature -> exit 2"

# Test 6: Wrong tag / foreign identity (mock cosign expects v0.2.1 while installer sends v0.2.0) -> exit 2
set +e
MOCK_EXPECT_TAG=v0.2.1 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst6" \
  run_installer >/dev/null 2>&1
RC=$?
set -e
[ "${RC}" -eq 2 ] || fail "Test 6 (wrong tag/identity): expected exit 2, got ${RC}"
pass "installer: wrong tag/workflow/repo identity -> exit 2"

# Test 7: Unsupported OS / arch -> exit 2
for pair in "Darwin x86_64" "FreeBSD x86_64" "MINGW64_NT-10.0 aarch64"; do
  OS_P="${pair%% *}"
  ARCH_P="${pair##* }"
  set +e
  MOCK_UNAME_S="${OS_P}" MOCK_UNAME_M="${ARCH_P}" MOCK_EXPECT_TAG=v0.2.0 INPUT_VERSION=v0.2.0 INSTALL_DIR="${WORK}/inst7" \
    run_installer >/dev/null 2>&1
  RC=$?
  set -e
  [ "${RC}" -eq 2 ] || fail "Test 7 (${pair}): expected exit 2, got ${RC}"
done
pass "installer: unsupported OS/arch -> exit 2"

# Test 8: Invalid INPUT_VERSION format (including multiline) -> exit 2 without calling curl
MULTILINE_VER=$'v0.1.0\nx'
CURL_LOG="${WORK}/curl_calls.log"
: > "${CURL_LOG}"
for bad_ver in "0.2.0" "v1.2" "v0.2.0/../evil" "" "${MULTILINE_VER}"; do
  set +e
  MOCK_CURL_LOG="${CURL_LOG}" INPUT_VERSION="${bad_ver}" INSTALL_DIR="${WORK}/inst8" run_installer >/dev/null 2>&1
  RC=$?
  set -e
  [ "${RC}" -eq 2 ] || fail "Test 8 (version='${bad_ver}'): expected exit 2, got ${RC}"
done
[ ! -s "${CURL_LOG}" ] || fail "Test 8: curl must not be called for invalid INPUT_VERSION"
pass "installer: invalid/multiline INPUT_VERSION -> exit 2 without calling curl"

# --- Scan wrapper tests (scripts/run-action-scan.sh) ---
if [ -n "${VERIPII_TEST_BIN:-}" ]; then
  VERIPII_BIN="${VERIPII_TEST_BIN}"
elif [ -x "${ROOT_DIR}/target/debug/veripii" ]; then
  VERIPII_BIN="${ROOT_DIR}/target/debug/veripii"
elif [ -x "${ROOT_DIR}/target/debug/veripii.exe" ]; then
  VERIPII_BIN="${ROOT_DIR}/target/debug/veripii.exe"
else
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --locked --bin veripii >&2
  if [ -x "${ROOT_DIR}/target/debug/veripii.exe" ]; then
    VERIPII_BIN="${ROOT_DIR}/target/debug/veripii.exe"
  else
    VERIPII_BIN="${ROOT_DIR}/target/debug/veripii"
  fi
fi

SCAN_FILE="${WORK}/sample.txt"
printf 'card=%s%s\nuser@acme-corp.io\ncard=%s%s # veripii:allow pci.pan synthetic\n' \
  "45320151" "12830366" "45320151" "12830366" > "${SCAN_FILE}"

# Expected active findings: 1 HardBlock + 1 Warn = 2 (Ignored excluded)
for fmt in human jsonl json sarif markdown html; do
  GH_OUT="${WORK}/gh_out_${fmt}.txt"
  SARIF_OUT="${WORK}/out_${fmt}.sarif"
  : > "${GH_OUT}"
  VERIPII_BIN="${VERIPII_BIN}" \
    INPUT_FORMAT="${fmt}" \
    INPUT_AI="false" \
    INPUT_WARN_EXIT_CODE="false" \
    INPUT_SARIF_FILE="${SARIF_OUT}" \
    GITHUB_OUTPUT="${GH_OUT}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
  F_COUNT="$(awk -F= '$1=="findings"{print $2}' "${GH_OUT}")"
  EXIT_VAL="$(awk -F= '$1=="exit_code"{print $2}' "${GH_OUT}")"
  REP_VAL="$(awk -F= '$1=="report_path"{print $2}' "${GH_OUT}")"
  [ "${EXIT_VAL}" = "1" ] || fail "scan (${fmt}): expected exit_code=1, got '${EXIT_VAL}'"
  [ "${F_COUNT}" = "2" ] || fail "scan (${fmt}): expected findings=2, got '${F_COUNT}'"
  if [ "${fmt}" = "sarif" ]; then
    [ "${REP_VAL}" = "${SARIF_OUT}" ] && [ -f "${SARIF_OUT}" ] || fail "scan (sarif): missing report_path"
  else
    [ -z "${REP_VAL}" ] || fail "scan (${fmt}): expected empty report_path, got '${REP_VAL}'"
  fi
done
pass "scan wrapper: findings=2 (hard_block+block+warn only) across all 6 formats"

# Unwritable SARIF path -> exit_code=2, report_path="", findings=""
GH_OUT_ERR="${WORK}/gh_out_err.txt"
: > "${GH_OUT_ERR}"
VERIPII_BIN="${VERIPII_BIN}" \
  INPUT_FORMAT="sarif" \
  INPUT_SARIF_FILE="${WORK}/nonexistent_dir/veripii.sarif" \
  GITHUB_OUTPUT="${GH_OUT_ERR}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>&1
[ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OUT_ERR}")" = "2" ] || fail "unwritable sarif: expected exit_code=2"
[ -z "$(awk -F= '$1=="report_path"{print $2}' "${GH_OUT_ERR}")" ] || fail "unwritable sarif: expected empty report_path"
[ -z "$(awk -F= '$1=="findings"{print $2}' "${GH_OUT_ERR}")" ] || fail "unwritable sarif: expected empty findings"
pass "scan wrapper: unwritable SARIF path -> exit_code=2 and empty report_path"

# Unparseable output -> findings="" (NOT 0)
BAD_BIN="${WORK}/bad_veripii"
cat > "${BAD_BIN}" <<'EOF'
#!/usr/bin/env bash
echo "unexpected crash output"
exit 2
EOF
chmod +x "${BAD_BIN}"
GH_OUT_BAD="${WORK}/gh_out_bad.txt"
: > "${GH_OUT_BAD}"
VERIPII_BIN="${BAD_BIN}" \
  INPUT_FORMAT="human" \
  GITHUB_OUTPUT="${GH_OUT_BAD}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OUT_BAD}")" = "2" ] || fail "unparseable output: expected exit_code=2"
[ -z "$(awk -F= '$1=="findings"{print $2}' "${GH_OUT_BAD}")" ] || fail "unparseable output: expected empty findings, not 0"
pass "scan wrapper: unparseable output -> empty findings (not 0)"

# Scanner exits 2 with --format sarif -> exit_code=2 and empty report_path/findings
GH_OUT_SARIF_ERR="${WORK}/gh_out_sarif_err.txt"
SARIF_ERR_FILE="${WORK}/sarif_err.sarif"
: > "${GH_OUT_SARIF_ERR}"
VERIPII_BIN="${BAD_BIN}" \
  INPUT_FORMAT="sarif" \
  INPUT_SARIF_FILE="${SARIF_ERR_FILE}" \
  GITHUB_OUTPUT="${GH_OUT_SARIF_ERR}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OUT_SARIF_ERR}")" = "2" ] || fail "sarif error: expected exit_code=2"
[ -z "$(awk -F= '$1=="report_path"{print $2}' "${GH_OUT_SARIF_ERR}")" ] || fail "sarif error: expected empty report_path"
[ -z "$(awk -F= '$1=="findings"{print $2}' "${GH_OUT_SARIF_ERR}")" ] || fail "sarif error: expected empty findings"
pass "scan wrapper: scanner exit 2 with --format sarif -> exit_code=2 and empty report_path"

# Scanner exits 0, 1, or 3 with empty SARIF output -> exit_code=2 and empty report_path/findings
for empty_rc in 0 1 3; do
  EMPTY_BIN="${WORK}/empty_sarif_${empty_rc}"
  cat > "${EMPTY_BIN}" <<EOF
#!/usr/bin/env bash
exit ${empty_rc}
EOF
  chmod +x "${EMPTY_BIN}"
  GH_OUT_EMPTY="${WORK}/gh_out_empty_${empty_rc}.txt"
  SARIF_EMPTY_FILE="${WORK}/sarif_empty_${empty_rc}.sarif"
  : > "${GH_OUT_EMPTY}"
  VERIPII_BIN="${EMPTY_BIN}" \
    INPUT_FORMAT="sarif" \
    INPUT_SARIF_FILE="${SARIF_EMPTY_FILE}" \
    GITHUB_OUTPUT="${GH_OUT_EMPTY}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
  [ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OUT_EMPTY}")" = "2" ] || fail "empty sarif (rc=${empty_rc}): expected exit_code=2"
  [ -z "$(awk -F= '$1=="report_path"{print $2}' "${GH_OUT_EMPTY}")" ] || fail "empty sarif (rc=${empty_rc}): expected empty report_path"
  [ -z "$(awk -F= '$1=="findings"{print $2}' "${GH_OUT_EMPTY}")" ] || fail "empty sarif (rc=${empty_rc}): expected empty findings"
done
pass "scan wrapper: empty SARIF on exit 0/1/3 -> exit_code=2 and empty report_path/findings"

# Test: real Windows .zip extraction via installer
WIN_PKG="veripii-v0.2.0-x86_64-pc-windows-msvc"
mkdir -p "${FIXTURE_DIR}/${WIN_PKG}"
printf '#!/usr/bin/env bash\necho "veripii 0.2.0-win-zip"\n' > "${FIXTURE_DIR}/${WIN_PKG}/veripii.exe"
chmod +x "${FIXTURE_DIR}/${WIN_PKG}/veripii.exe"
WIN_ZIP="${FIXTURE_DIR}/${WIN_PKG}.zip"
if command -v zip >/dev/null 2>&1; then
  (cd "${FIXTURE_DIR}" && zip -rq "${WIN_ZIP}" "${WIN_PKG}")
elif command -v powershell.exe >/dev/null 2>&1; then
  WIN_SRC="$(cygpath -w "${FIXTURE_DIR}/${WIN_PKG}")"
  WIN_DST="$(cygpath -w "${WIN_ZIP}")"
  powershell.exe -NoProfile -Command "Compress-Archive -Path '${WIN_SRC}' -DestinationPath '${WIN_DST}' -Force"
else
  python3 -c '
import os, sys, zipfile
root = sys.argv[1]
pkg = sys.argv[2]
out_zip = sys.argv[3]
with zipfile.ZipFile(out_zip, "w") as zf:
    for base, _, files in os.walk(os.path.join(root, pkg)):
        for fn in files:
            full = os.path.join(base, fn)
            zf.write(full, os.path.relpath(full, root))
' "${FIXTURE_DIR}" "${WIN_PKG}" "${WIN_ZIP}"
fi
WIN_SHA="$(compute_sha256 "${WIN_ZIP}")"
printf '%s  %s\n' "${WIN_SHA}" "${WIN_PKG}.zip" >> "${FIXTURE_DIR}/SHA256SUMS.txt"

WIN_OUT_BIN="$(
  MOCK_UNAME_S="MINGW64_NT-10.0" \
  MOCK_UNAME_M="x86_64" \
  MOCK_EXPECT_TAG=v0.2.0 \
  INPUT_VERSION=v0.2.0 \
  INSTALL_DIR="${WORK}/inst_win" \
  run_installer
)" || fail "installer (Windows zip): exited non-zero"
[ "${WIN_OUT_BIN}" = "${WORK}/inst_win/veripii.exe" ] || fail "installer (Windows zip): unexpected path ${WIN_OUT_BIN}"
[ -x "${WIN_OUT_BIN}" ] || fail "installer (Windows zip): veripii.exe not executable"
pass "installer: extracts real Windows .zip archive cleanly"

# Test: scripts/check-release-tag.sh
TAG_CHECKER="${ROOT_DIR}/scripts/check-release-tag.sh"
TEST_CARGO="${WORK}/TestCargo.toml"

cat > "${TEST_CARGO}" <<'EOF'
[workspace.package]
version = "0.2.0"

[workspace.dependencies]
serde = "1.0"
EOF
GH_TAG_OUT="${WORK}/tag_out_1.txt"
: > "${GH_TAG_OUT}"
RELEASE_TAG="v0.2.0" CARGO_TOML="${TEST_CARGO}" GITHUB_OUTPUT="${GH_TAG_OUT}" "${TAG_CHECKER}" >/dev/null
[ "$(awk -F= '$1=="is_prerelease"{print $2}' "${GH_TAG_OUT}")" = "false" ] || fail "check-release-tag: expected is_prerelease=false"

cat > "${TEST_CARGO}" <<'EOF'
[workspace.package]
version = "0.2.0-rc.1"
EOF
GH_TAG_OUT2="${WORK}/tag_out_2.txt"
: > "${GH_TAG_OUT2}"
RELEASE_TAG="v0.2.0-rc.1" CARGO_TOML="${TEST_CARGO}" GITHUB_OUTPUT="${GH_TAG_OUT2}" "${TAG_CHECKER}" >/dev/null
[ "$(awk -F= '$1=="is_prerelease"{print $2}' "${GH_TAG_OUT2}")" = "true" ] || fail "check-release-tag: expected is_prerelease=true"

for bad_tag in "v0.2.0" "v0.1.0" "0.2.0-rc.1" $'v0.2.0-rc.1\nx'; do
  set +e
  RELEASE_TAG="${bad_tag}" CARGO_TOML="${TEST_CARGO}" "${TAG_CHECKER}" >/dev/null 2>&1
  RC=$?
  set -e
  [ "${RC}" -eq 2 ] || fail "check-release-tag (bad_tag='${bad_tag}'): expected exit 2, got ${RC}"
done
pass "check-release-tag: validates tag vs Cargo.toml and prerelease flag"

# Test: scripts/prepare-docker-context.sh verifies checksum + architecture before any output
CTX_SCRIPT="${ROOT_DIR}/scripts/prepare-docker-context.sh"
CTX_DIST="${WORK}/ctx_dist"
mkdir -p "${CTX_DIST}"
make_ctx_archive() { # <target> <e_machine octal low byte>
  local pkg="veripii-v9.9.9-$1"
  mkdir -p "${WORK}/ctx_stage/${pkg}"
  printf "\\177ELF\\002\\001\\001\\0\\0\\0\\0\\0\\0\\0\\0\\0\\003\\0\\$2\\0payload-$1" > "${WORK}/ctx_stage/${pkg}/veripii"
  (cd "${WORK}/ctx_stage" && tar -czf - "${pkg}") > "${CTX_DIST}/${pkg}.tar.gz"
  local sum
  if command -v sha256sum >/dev/null 2>&1; then
    sum="$(sha256sum < "${CTX_DIST}/${pkg}.tar.gz" | awk '{print $1}')"
  else
    sum="$(shasum -a 256 < "${CTX_DIST}/${pkg}.tar.gz" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "${sum}" "${pkg}.tar.gz" > "${CTX_DIST}/${pkg}.tar.gz.sha256"
}
expect_ctx_fail() { # <label>
  set +e
  VERSION_TAG=v9.9.9 DIST_DIR="${CTX_DIST}" OUT_DIR="${WORK}/ctx_bad" "${CTX_SCRIPT}" >/dev/null 2>&1
  local rc=$?
  set -e
  [ "${rc}" -eq 2 ] || fail "prepare-docker-context ($1): expected exit 2, got ${rc}"
  [ ! -e "${WORK}/ctx_bad" ] || fail "prepare-docker-context ($1): must not leave output"
}
expect_ctx_fail "missing archives"
make_ctx_archive x86_64-unknown-linux-musl 076
expect_ctx_fail "missing arm64"
make_ctx_archive aarch64-unknown-linux-musl 076
expect_ctx_fail "amd64 binary in arm64 archive"
make_ctx_archive aarch64-unknown-linux-musl 267
VERSION_TAG=v9.9.9 DIST_DIR="${CTX_DIST}" OUT_DIR="${WORK}/ctx_ok" "${CTX_SCRIPT}"
for pair in amd64:x86_64 arm64:aarch64; do
  cmp "${WORK}/ctx_ok/${pair%%:*}/veripii" "${WORK}/ctx_stage/veripii-v9.9.9-${pair#*:}-unknown-linux-musl/veripii" \
    || fail "prepare-docker-context: wrong ${pair%%:*} binary"
done
printf 'x' >> "${CTX_DIST}/veripii-v9.9.9-aarch64-unknown-linux-musl.tar.gz"
expect_ctx_fail "corrupted archive"
pass "prepare-docker-context: verifies checksum and architecture, lays out per-arch binaries"

# Test: scripts/extract-gitlab-install.sh + verify-release.yml wiring
GITLAB_EXTRACTOR="${ROOT_DIR}/scripts/extract-gitlab-install.sh"
GITLAB_TPL="${ROOT_DIR}/templates/gitlab/veripii.gitlab-ci.yml"
VERIFY_WF="${ROOT_DIR}/.github/workflows/verify-release.yml"

GL_IMAGE="$("${GITLAB_EXTRACTOR}" --image "${GITLAB_TPL}")"
GL_COSIGN_VER="$("${GITLAB_EXTRACTOR}" --var COSIGN_VERSION "${GITLAB_TPL}")"
GL_COSIGN_SHA="$("${GITLAB_EXTRACTOR}" --var COSIGN_SHA256 "${GITLAB_TPL}")"
[ "${GL_IMAGE}" = "alpine/git:v2.47.2@sha256:062a01ad7a0eb17cff382bc5e26086b4d710e56dfdfdf001109a49b6d9bd378c" ] \
  || fail "extract-gitlab-install: unexpected image '${GL_IMAGE}'"
[ "${GL_COSIGN_VER}" = "v2.5.0" ] || fail "extract-gitlab-install: unexpected COSIGN_VERSION '${GL_COSIGN_VER}'"
[ "${GL_COSIGN_SHA}" = "1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188" ] \
  || fail "extract-gitlab-install: unexpected COSIGN_SHA256 '${GL_COSIGN_SHA}'"

GL_REAL_SH="${WORK}/gitlab_real.sh"
"${GITLAB_EXTRACTOR}" --script "${GITLAB_TPL}" > "${GL_REAL_SH}"
sh -n "${GL_REAL_SH}" || fail "extract-gitlab-install: extracted script failed sh -n"
grep -qF "apk add --no-cache curl tar" "${GL_REAL_SH}" || fail "extract-gitlab-install: missing apk add command"
grep -qF "cosign verify-blob" "${GL_REAL_SH}" || fail "extract-gitlab-install: missing cosign verify-blob command"
grep -qF "COSIGN_VERSION='v2.5.0'" "${GL_REAL_SH}" || fail "extract-gitlab-install: missing COSIGN_VERSION export"
grep -qF "COSIGN_SHA256='1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188'" "${GL_REAL_SH}" \
  || fail "extract-gitlab-install: missing COSIGN_SHA256 export"
if grep -qE '^export VERIPII_VERSION=' "${GL_REAL_SH}"; then
  fail "extract-gitlab-install: must not hardcode export VERIPII_VERSION"
fi
pass "extract-gitlab-install: extracts image, cosign vars, and before_script from GitLab template"

# Mutation test: changing template image/versions/before_script changes extracted output
GL_MUTATED_TPL="${WORK}/mutated.gitlab-ci.yml"
NEW_GL_IMAGE="alpine/git:v9.9.9@sha256:1111111111111111111111111111111111111111111111111111111111111111"
NEW_COSIGN_VER="v9.8.7"
NEW_COSIGN_SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
awk -v new_img="${NEW_GL_IMAGE}" -v new_ver="${NEW_COSIGN_VER}" -v new_sha="${NEW_COSIGN_SHA}" '
  {
    sub(/\r$/, "")
    if ($0 ~ /^[ ]*name:[ ]*alpine\/git:/) {
      print "    name: " new_img
      next
    }
    if ($0 ~ /^[ ]*COSIGN_VERSION:/) {
      print "    COSIGN_VERSION: \"" new_ver "\""
      next
    }
    if ($0 ~ /^[ ]*COSIGN_SHA256:/) {
      print "    COSIGN_SHA256: \"" new_sha "\""
      next
    }
    if ($0 ~ /^[ ]*- apk add --no-cache curl tar$/) {
      print "    - apk add --no-cache curl tar ca-certificates"
      next
    }
    print $0
    if ($0 ~ /^[ ]*set -eu$/) {
      print "      echo \"TEMPLATE_CMD_CHANGED_MARKER\""
    }
  }
' "${GITLAB_TPL}" > "${GL_MUTATED_TPL}"

MUT_IMAGE="$("${GITLAB_EXTRACTOR}" --image "${GL_MUTATED_TPL}")"
MUT_VER="$("${GITLAB_EXTRACTOR}" --var COSIGN_VERSION "${GL_MUTATED_TPL}")"
MUT_SHA="$("${GITLAB_EXTRACTOR}" --var COSIGN_SHA256 "${GL_MUTATED_TPL}")"
[ "${MUT_IMAGE}" = "${NEW_GL_IMAGE}" ] || fail "mutated GitLab template: expected new image"
[ "${MUT_VER}" = "${NEW_COSIGN_VER}" ] || fail "mutated GitLab template: expected new COSIGN_VERSION"
[ "${MUT_SHA}" = "${NEW_COSIGN_SHA}" ] || fail "mutated GitLab template: expected new COSIGN_SHA256"

GL_MUTATED_SH="${WORK}/gitlab_mutated.sh"
"${GITLAB_EXTRACTOR}" --script "${GL_MUTATED_TPL}" > "${GL_MUTATED_SH}"
sh -n "${GL_MUTATED_SH}" || fail "mutated GitLab template: extracted script failed sh -n"
grep -qF "apk add --no-cache curl tar ca-certificates" "${GL_MUTATED_SH}" \
  || fail "mutated GitLab template: missing updated apk add command"
grep -qF 'echo "TEMPLATE_CMD_CHANGED_MARKER"' "${GL_MUTATED_SH}" \
  || fail "mutated GitLab template: missing injected command marker"
if grep -qF "COSIGN_VERSION='v2.5.0'" "${GL_MUTATED_SH}" || grep -qF "v2.47.2@sha256:062a01ad" "${GL_MUTATED_SH}"; then
  fail "mutated GitLab template: stale template values remained in extracted script"
fi
pass "extract-gitlab-install: template changes propagate directly to image, cosign vars, and commands"

# Runtime env-override test: VERIPII_VERSION overridden while template Cosign vars come from file
GL_EXEC_TPL="${WORK}/exec.gitlab-ci.yml"
cat > "${GL_EXEC_TPL}" <<EOF
veripii_mr_scan:
  image:
    name: ${NEW_GL_IMAGE}
  variables:
    VERIPII_VERSION: "v0.2.0"
    COSIGN_VERSION: "${NEW_COSIGN_VER}"
    COSIGN_SHA256: "${NEW_COSIGN_SHA}"
  before_script:
    - echo "step1"
    - |
      printf '%s|%s|%s\n' "\${VERIPII_VERSION}" "\${COSIGN_VERSION}" "\${COSIGN_SHA256}"
EOF
GL_EXEC_SH="${WORK}/gitlab_exec.sh"
"${GITLAB_EXTRACTOR}" --script "${GL_EXEC_TPL}" > "${GL_EXEC_SH}"
EXEC_OUT="$(VERIPII_VERSION="v0.2.0-rc.1" sh -eu "${GL_EXEC_SH}")"
EXP_EXEC_OUT=$'step1\nv0.2.0-rc.1|'"${NEW_COSIGN_VER}|${NEW_COSIGN_SHA}"
[ "${EXEC_OUT}" = "${EXP_EXEC_OUT}" ] || fail "extract-gitlab-install runtime env override: got '${EXEC_OUT}'"
pass "extract-gitlab-install: replaces only VERIPII_VERSION at runtime while preserving template variables"

# Failure test: missing before_script or missing file -> exit 2
GL_MISSING_BS="${WORK}/missing_bs.gitlab-ci.yml"
cat > "${GL_MISSING_BS}" <<EOF
veripii_mr_scan:
  image:
    name: ${NEW_GL_IMAGE}
  variables:
    COSIGN_VERSION: "${NEW_COSIGN_VER}"
    COSIGN_SHA256: "${NEW_COSIGN_SHA}"
EOF
for bad_args in "--script ${GL_MISSING_BS}" "--script ${WORK}/nonexistent.gitlab-ci.yml"; do
  set +e
  # shellcheck disable=SC2086
  "${GITLAB_EXTRACTOR}" ${bad_args} >/dev/null 2>&1
  RC=$?
  set -e
  [ "${RC}" -eq 2 ] || fail "extract-gitlab-install (${bad_args}): expected exit 2, got ${RC}"
done
pass "extract-gitlab-install: missing file or before_script -> exit 2"

# Workflow wiring check: uses extract-gitlab-install.sh and does not overwrite GITHUB_EVENT_PATH via GITHUB_ENV
grep -qF "scripts/extract-gitlab-install.sh" "${VERIFY_WF}" \
  || fail "verify-release.yml must extract GitLab install steps via scripts/extract-gitlab-install.sh"
if grep -qE 'GITHUB_ENV|> *"?\$\{?GITHUB_EVENT_PATH' "${VERIFY_WF}"; then
  fail "verify-release.yml must not use GITHUB_ENV or overwrite the runner event file"
fi
[ "$(grep -cF 'GITHUB_EVENT_PATH="${EVENT_FILE}" bash scripts/run-action-scan.sh' "${VERIFY_WF}")" -eq 2 ] \
  || fail "verify-release.yml must set GITHUB_EVENT_PATH for the scan process itself"
pass "verify-release.yml: uses GitLab extractor and sets the event path per scan process"

# Release & CI workflow checks: fail-fast: false, shared packaging script, Windows builds, and explicit shell: bash
RELEASE_WF="${ROOT_DIR}/.github/workflows/release.yml"
CI_WF="${ROOT_DIR}/.github/workflows/ci.yml"
ACTION_FILE="${ROOT_DIR}/action.yml"

awk '
  { sub(/\r$/, "") }
  /^  build-binaries:/ { in_job = 1; next }
  in_job && /^  [a-zA-Z0-9_-]+:/ { in_job = 0 }
  in_job && /^[ ]*fail-fast:[ ]*false$/ { ff = 1 }
  in_job && /scripts\/build-release-archive\.sh/ { shared++ }
  /^  (release|docker):/ { need_job = 1; next }
  need_job && /^  [a-zA-Z0-9_-]+:/ { need_job = 0 }
  need_job && /needs:[ ]*\[validate-tag, build-binaries\]/ { needs_ok++ }
  need_job && /(always\(\)|continue-on-error:[ ]*true)/ { bad_cond = 1 }
  END {
    if (!ff) { print "missing fail-fast: false in release.yml build-binaries" > "/dev/stderr"; exit 1 }
    if (shared < 2) { print "release.yml must use scripts/build-release-archive.sh for native and musl packaging" > "/dev/stderr"; exit 1 }
    if (needs_ok != 2) { print "release and docker jobs must both require build-binaries" > "/dev/stderr"; exit 1 }
    if (bad_cond) { print "release/docker must not bypass build-binaries failures" > "/dev/stderr"; exit 1 }
  }
' "${RELEASE_WF}" || fail "release.yml invariant check failed"

grep -qF "x86_64-pc-windows-msvc" "${CI_WF}" || fail "ci.yml missing x86_64-pc-windows-msvc release build"
grep -qF "windows-2025" "${CI_WF}" || fail "ci.yml missing windows-2025"
if grep -qE 'aarch64-pc-windows-msvc|windows-11-arm' "${CI_WF}" "${RELEASE_WF}" "${VERIFY_WF}" "${INSTALLER}"; then
  fail "Windows on ARM is not supported and must not be built or installed"
fi
grep -qF "scripts/build-release-archive.sh" "${CI_WF}" || fail "ci.yml must use scripts/build-release-archive.sh"
grep -qE 'veripii\.exe"? --version' "${CI_WF}" || fail "ci.yml must verify veripii.exe --version after unpack"

check_windows_shells() {
  local file="$1"
  local mode="$2"
  awk -v mode="${mode}" '
    { sub(/\r$/, "") }
    function check_step() {
      if (in_step && step_run && step_shell != "bash") {
        printf "%s:%s run step without shell: bash (got %s)\n", FILENAME, step_name, (step_shell == "" ? "<none>" : step_shell) > "/dev/stderr"
        bad = 1
      }
      in_step = 0; step_run = 0; step_shell = ""; step_name = ""
    }
    mode == "workflow" && /^  [a-zA-Z0-9_-]+:/ {
      check_step()
      job = $1
      sub(/:$/, "", job)
      in_win_job = (job == "build-binaries" || job == "action-scripts-test" || job == "windows-release-build" || job == "verify-action")
      next
    }
    mode == "action" && /^  steps:/ { in_win_job = 1; next }
    in_win_job && /^[ ]*- name:[ ]*/ {
      check_step()
      in_step = 1
      step_name = $0
      sub(/^[ ]*- name:[ ]*/, "", step_name)
      next
    }
    in_step && /^[ ]*shell:[ ]*/ {
      step_shell = $0
      sub(/^[ ]*shell:[ ]*/, "", step_shell)
      next
    }
    in_step && /^[ ]*run:[ ]*/ {
      step_run = 1
      next
    }
    END {
      check_step()
      if (bad) exit 1
    }
  ' "${file}" || fail "Windows shell audit failed in ${file}"
}

check_windows_shells "${RELEASE_WF}" "workflow"
check_windows_shells "${CI_WF}" "workflow"
check_windows_shells "${VERIFY_WF}" "workflow"
check_windows_shells "${ACTION_FILE}" "action"
pass "workflows & action: fail-fast: false, shared build script, Windows builds, and explicit shell: bash"

# Test: scripts/build-release-archive.sh --package-only produces valid archives & SHA-256 format
BUILD_PKG_SCRIPT="${ROOT_DIR}/scripts/build-release-archive.sh"
PKG_WORK="${WORK}/pkg_test"
mkdir -p "${PKG_WORK}/target/x86_64-unknown-linux-gnu/release" "${PKG_WORK}/target/x86_64-pc-windows-msvc/release"
printf 'license\n' > "${PKG_WORK}/LICENSE"
printf 'readme\n' > "${PKG_WORK}/README.md"
printf '#!/usr/bin/env bash\necho "veripii test"\n' > "${PKG_WORK}/target/x86_64-unknown-linux-gnu/release/veripii"
printf 'fake-exe\n' > "${PKG_WORK}/target/x86_64-pc-windows-msvc/release/veripii.exe"
chmod +x "${PKG_WORK}/target/x86_64-unknown-linux-gnu/release/veripii"

(
  cd "${PKG_WORK}"
  TARGET="x86_64-unknown-linux-gnu" VERSION_TAG="v0.2.0-rc.2" ARCHIVE_FORMAT="tar.gz" \
    bash "${BUILD_PKG_SCRIPT}" --package-only
)
TGZ_NAME="veripii-v0.2.0-rc.2-x86_64-unknown-linux-gnu.tar.gz"
[ -s "${PKG_WORK}/dist/${TGZ_NAME}" ] || fail "build-release-archive: missing tar.gz"
grep -Eq "^[0-9a-f]{64}  veripii-v0\\.2\\.0-rc\\.2-x86_64-unknown-linux-gnu\\.tar\\.gz$" "${PKG_WORK}/dist/${TGZ_NAME}.sha256" \
  || fail "build-release-archive: invalid tar.gz sha256 line: $(cat "${PKG_WORK}/dist/${TGZ_NAME}.sha256")"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${PKG_WORK}/dist" && sha256sum -c "${TGZ_NAME}.sha256" >/dev/null) || fail "build-release-archive: tar.gz sha256sum check failed"
else
  (cd "${PKG_WORK}/dist" && shasum -a 256 -c "${TGZ_NAME}.sha256" >/dev/null) || fail "build-release-archive: tar.gz shasum check failed"
fi

if command -v pwsh >/dev/null 2>&1 || command -v powershell.exe >/dev/null 2>&1 || command -v zip >/dev/null 2>&1; then
  (
    cd "${PKG_WORK}"
    TARGET="x86_64-pc-windows-msvc" VERSION_TAG="v0.2.0-rc.2" ARCHIVE_FORMAT="zip" \
      bash "${BUILD_PKG_SCRIPT}" --package-only
  )
  ZIP_NAME="veripii-v0.2.0-rc.2-x86_64-pc-windows-msvc.zip"
  [ -s "${PKG_WORK}/dist/${ZIP_NAME}" ] || fail "build-release-archive: missing zip"
  grep -Eq "^[0-9a-f]{64}  veripii-v0\\.2\\.0-rc\\.2-x86_64-pc-windows-msvc\\.zip$" "${PKG_WORK}/dist/${ZIP_NAME}.sha256" \
    || fail "build-release-archive: invalid zip sha256 line: $(cat "${PKG_WORK}/dist/${ZIP_NAME}.sha256")"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${PKG_WORK}/dist" && sha256sum -c "${ZIP_NAME}.sha256" >/dev/null) || fail "build-release-archive: zip sha256sum check failed"
  else
    (cd "${PKG_WORK}/dist" && shasum -a 256 -c "${ZIP_NAME}.sha256" >/dev/null) || fail "build-release-archive: zip shasum check failed"
  fi
fi
pass "build-release-archive: packages tar.gz/zip with verified SHA-256 format"

echo "All ${PASS} action script tests passed."
