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
  python3 -I -c '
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
  printf 'license\n' > "${WORK}/ctx_stage/${pkg}/LICENSE"
  printf 'third parties\n' > "${WORK}/ctx_stage/${pkg}/THIRD-PARTY-LICENSES.txt"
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
grep -qx 'third parties' "${WORK}/ctx_ok/doc/THIRD-PARTY-LICENSES.txt" \
  || fail "prepare-docker-context: THIRD-PARTY-LICENSES.txt missing from the image context"
grep -q 'doc/THIRD-PARTY-LICENSES.txt /usr/share/doc/veripii/' "${ROOT_DIR}/Dockerfile.release" \
  || fail "Dockerfile.release: must copy the licences into /usr/share/doc/veripii"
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
  /^  update-package-manifests:/ { pkg_job = 1; next }
  pkg_job && /^  [a-zA-Z0-9_-]+:/ { pkg_job = 0 }
  pkg_job && /createCommitOnBranch/ { pkg_commit_api = 1 }
  pkg_job && /isValid/ { pkg_sig_check = 1 }
  pkg_job && /git commit/ { pkg_bad_git = 1 }
  pkg_job && /git push --force-with-lease/ { pkg_bad_force = 1 }
  END {
    if (!ff) { print "missing fail-fast: false in release.yml build-binaries" > "/dev/stderr"; exit 1 }
    if (shared < 2) { print "release.yml must use scripts/build-release-archive.sh for native and musl packaging" > "/dev/stderr"; exit 1 }
    if (needs_ok != 2) { print "release and docker jobs must both require build-binaries" > "/dev/stderr"; exit 1 }
    if (bad_cond) { print "release/docker must not bypass build-binaries failures" > "/dev/stderr"; exit 1 }
    if (!pkg_commit_api) { print "release.yml update-package-manifests must use createCommitOnBranch" > "/dev/stderr"; exit 1 }
    if (!pkg_sig_check) { print "release.yml update-package-manifests must verify signature.isValid" > "/dev/stderr"; exit 1 }
    if (pkg_bad_git) { print "release.yml update-package-manifests must not use local git commit" > "/dev/stderr"; exit 1 }
    if (pkg_bad_force) { print "release.yml update-package-manifests must not use git push --force-with-lease" > "/dev/stderr"; exit 1 }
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
printf 'third parties\n' > "${PKG_WORK}/THIRD-PARTY-LICENSES.txt"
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
tar -tzf "${PKG_WORK}/dist/${TGZ_NAME}" | grep -qx "veripii-v0.2.0-rc.2-x86_64-unknown-linux-gnu/THIRD-PARTY-LICENSES.txt" \
  || fail "build-release-archive: the archive must hold THIRD-PARTY-LICENSES.txt"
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
printf '#!/usr/bin/env bash\necho "veripii test (veripii-net)"\n' > "${PKG_WORK}/target/x86_64-unknown-linux-gnu/release/veripii-net"
(
  cd "${PKG_WORK}"
  TARGET="x86_64-unknown-linux-gnu" VERSION_TAG="v0.2.0-rc.2" ARCHIVE_FORMAT="tar.gz" VARIANT="net" \
    bash "${BUILD_PKG_SCRIPT}" --package-only
)
NET_NAME="veripii-net-v0.2.0-rc.2-x86_64-unknown-linux-gnu"
tar -tzf "${PKG_WORK}/dist/${NET_NAME}.tar.gz" | grep -qx "${NET_NAME}/veripii-net" \
  || fail "build-release-archive: the net archive must hold veripii-net"
grep -Eq "^[0-9a-f]{64}  ${NET_NAME//./\\.}\\.tar\\.gz$" "${PKG_WORK}/dist/${NET_NAME}.tar.gz.sha256" \
  || fail "build-release-archive: invalid net sha256 line"
if (cd "${PKG_WORK}" && TARGET="x86_64-unknown-linux-gnu" VERSION_TAG="v1" VARIANT="bogus" \
  bash "${BUILD_PKG_SCRIPT}" --package-only >/dev/null 2>&1); then
  fail "build-release-archive: an unknown VARIANT must be refused"
fi
pass "build-release-archive: packages tar.gz/zip with verified SHA-256 format"

# --- Stage 3 Action, Summary, GitLab Template, and PR Comment Tests ---
RENDER_SUMMARY="${ROOT_DIR}/scripts/render-github-summary.sh"
POST_COMMENT="${ROOT_DIR}/scripts/post-pr-comment.sh"
GITLAB_TPL_FILE="${ROOT_DIR}/templates/gitlab/veripii.gitlab-ci.yml"
ACTION_FILE="${ROOT_DIR}/action.yml"

find_python() {
  local candidate
  for candidate in python3 python; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -I -c 'import json, http.server, sys' >/dev/null 2>&1; then
        printf '%s\n' "${candidate}"
        return 0
      fi
    fi
  done
  return 1
}
PYTHON_BIN="$(find_python)" || fail "Python 3 is required for Stage 3 script tests"

# Check action.yml Variant A invariants and GitLab template invariants
CRATE_VERSION="$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version[[:space:]]*=/{gsub(/.*=[[:space:]]*"|".*/,""); print; exit}' "${ROOT_DIR}/Cargo.toml")"
[ -n "${CRATE_VERSION}" ] || fail "could not read the workspace version from Cargo.toml"
grep -qF "default: \"v${CRATE_VERSION}\"" "${ACTION_FILE}" \
  || fail "action.yml must default to v${CRATE_VERSION}, the version in Cargo.toml"
grep -qF "VERIPII_VERSION: v${CRATE_VERSION}" "${ROOT_DIR}/templates/github/veripii-pr.yml" \
  || fail "GitHub template must install v${CRATE_VERSION}"
grep -qF "VERIPII_VERSION: \"v${CRATE_VERSION}\"" "${GITLAB_TPL_FILE}" \
  || fail "GitLab template must install v${CRATE_VERSION}"
grep -qF 'default: "human"' "${ACTION_FILE}" || fail "action.yml must keep default format human"
grep -qF "comment-pr:" "${ACTION_FILE}" || fail "action.yml must define comment-pr input"
if grep -qF "pull_request_target" "${ROOT_DIR}/.github/workflows/"*.yml; then
  fail "workflows must not use pull_request_target"
fi
if grep -qE '^[ ]*sarif:[ ]*veripii\.sarif' "${GITLAB_TPL_FILE}"; then
  fail "GitLab template must not contain reports:sarif"
fi
grep -qF "when: always" "${GITLAB_TPL_FILE}" || fail "GitLab template must keep when: always"
pass "action.yml & GitLab template: Variant A defaults and GitLab artifact settings preserved"

# Legacy binary compatibility + strict failure on Stage 3 formats/--report without fallback
OLD_BIN="${WORK}/old_veripii_v010"
cat > "${OLD_BIN}" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  if [ "$arg" = "--help" ] || [ "$arg" = "-h" ]; then
    cat <<'HELP'
Usage: veripii [OPTIONS] [COMMAND]

Options:
      --format <FORMAT>  Output format [default: human] [possible values: human, jsonl, json, sarif, markdown, html]
      --no-ai            Disable AI
  -h, --help             Print help
HELP
    exit 0
  fi
done
for arg in "$@"; do
  if [ "$arg" = "--report" ] || [ "$arg" = "--no-global-config" ]; then
    echo "error: unexpected argument '$arg'" >&2
    exit 2
  fi
done
echo "[WARN] contact.email (contact) sample.txt:1 [len=18, fp=1234567890abcdef]"
echo "Summary: units=1 bytes=20 hard_block=0 block=0 warn=1 ai_checked=0 ai_confirmed=0 suppressed_ai=0 ignored=0 inline_allow=0 duration=1ms"
echo "Outcome: exit=0 (reason: 1 warn findings)"
exit 0
EOF
chmod +x "${OLD_BIN}"

# Legacy defaults (human, no comment-pr) keep working unchanged on old binary
GH_OLD_DEF="${WORK}/gh_old_default.txt"
: > "${GH_OLD_DEF}"
VERIPII_BIN="${OLD_BIN}" \
  INPUT_FORMAT="human" \
  INPUT_COMMENT_PR="false" \
  GITHUB_OUTPUT="${GH_OLD_DEF}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OLD_DEF}")" = "0" ] || fail "legacy binary + default human failed"
[ "$(awk -F= '$1=="findings"{print $2}' "${GH_OLD_DEF}")" = "1" ] || fail "legacy binary + default human findings mismatch"

# Stage 3 features against old binary must exit 2 with clear error and no fallback
for case_pair in \
  "github:false" \
  "gitlab-codequality:false" \
  "human:true"; do
  FMT_P="${case_pair%%:*}"
  CPR_P="${case_pair##*:}"
  GH_OLD_ERR="${WORK}/gh_old_${FMT_P}_${CPR_P}.txt"
  ERR_LOG="${WORK}/old_err_${FMT_P}_${CPR_P}.log"
  : > "${GH_OLD_ERR}"
  VERIPII_BIN="${OLD_BIN}" \
    INPUT_FORMAT="${FMT_P}" \
    INPUT_COMMENT_PR="${CPR_P}" \
    RUNNER_TEMP="${WORK}" \
    GITHUB_OUTPUT="${GH_OLD_ERR}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>"${ERR_LOG}"
  [ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_OLD_ERR}")" = "2" ] \
    || fail "old binary (${case_pair}): expected exit_code=2"
  grep -qi "does not support" "${ERR_LOG}" \
    || fail "old binary (${case_pair}): expected clear unsupported error message"
done
pass "scan wrapper: legacy binary works with defaults and rejects unsupported Stage 3 options with exit 2"

# --- Image scan through the Action (`image`, `base-image`, `platform` inputs) ---
# make_image <out.tar> <layer source dir>...: a `docker save` archive (manifest.json,
# config.json and one <n>/layer.tar per directory), built without Docker.
make_image() {
  local out="$1"
  shift
  local pack n=0 src sum layers="" diff_ids=""
  pack="$(mktemp -d "${WORK}/image_pack.XXXXXX")"
  local -a parts=(manifest.json config.json)
  for src in "$@"; do
    n=$((n + 1))
    mkdir -p "${pack}/${n}"
    COPYFILE_DISABLE=1 tar -C "${src}" -cf "${pack}/${n}/layer.tar" .
    sum="$(compute_sha256 "${pack}/${n}/layer.tar")"
    layers="${layers:+${layers},}\"${n}/layer.tar\""
    diff_ids="${diff_ids:+${diff_ids},}\"sha256:${sum}\""
    parts+=("${n}")
  done
  printf '{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[%s]},"history":[]}' \
    "${diff_ids}" > "${pack}/config.json"
  printf '[{"Config":"config.json","RepoTags":["app:ci"],"Layers":[%s]}]' "${layers}" > "${pack}/manifest.json"
  COPYFILE_DISABLE=1 tar -C "${pack}" -cf "${out}" "${parts[@]}"
}

IMG_SRC_BASE="${WORK}/image_src_base"
IMG_SRC_APP="${WORK}/image_src_app"
mkdir -p "${IMG_SRC_BASE}/srv" "${IMG_SRC_APP}/app"
printf 'card=%s%s\n' "45320151" "12830366" > "${IMG_SRC_BASE}/srv/customers.txt"
printf 'contact %s@%s\n' "user" "acme-corp.io" > "${IMG_SRC_APP}/app/contact.txt"
# Names with a space and a leading '-' must reach veripii as one path, not a flag.
IMG_DIR="${WORK}/image dir"
mkdir -p "${IMG_DIR}"
IMG_APP="${IMG_DIR}/-app.tar"
IMG_BASE="${IMG_DIR}/base.tar"
make_image "${IMG_APP}" "${IMG_SRC_BASE}" "${IMG_SRC_APP}"
make_image "${IMG_BASE}" "${IMG_SRC_BASE}"

# Runs the wrapper without arguments, as action.yml does; prints the outputs file.
run_image_action() {
  local out="$1"
  shift
  : > "${out}"
  env VERIPII_BIN="${VERIPII_BIN}" INPUT_AI="false" GITHUB_OUTPUT="${out}" RUNNER_TEMP="${WORK}" "$@" \
    "${SCAN_WRAPPER}" >/dev/null 2>"${out}.err"
}
sarif_results() {
  awk '/"results"[[:space:]]*:[[:space:]]*\[/ { r = 1 } r && /"level"[[:space:]]*:[[:space:]]*"(error|warning)"/ { n++ } END { print n + 0 }' "$1"
}
output_of() {
  awk -F= -v key="$2" '$1 == key { print substr($0, length(key) + 2) }' "$1"
}

# Every layer is read: the card in the first layer and the email in the second.
GH_IMG="${WORK}/gh_img.txt"
for fmt in human json; do
  run_image_action "${GH_IMG}" INPUT_FORMAT="${fmt}" INPUT_IMAGE="${IMG_APP}"
  [ "$(output_of "${GH_IMG}" exit_code)" = "1" ] || fail "image (${fmt}): expected exit_code=1, got '$(output_of "${GH_IMG}" exit_code)'"
  [ "$(output_of "${GH_IMG}" findings)" = "2" ] || fail "image (${fmt}): expected findings=2, got '$(output_of "${GH_IMG}" findings)'"
done

# Surrounding whitespace and a trailing newline (YAML block scalar) are ignored.
run_image_action "${GH_IMG}" INPUT_FORMAT="human" INPUT_IMAGE="  ${IMG_APP}
"
[ "$(output_of "${GH_IMG}" findings)" = "2" ] || fail "image with surrounding whitespace: expected findings=2"

# SARIF report, as with `scan ci`.
IMG_SARIF="${WORK}/image.sarif"
run_image_action "${GH_IMG}" INPUT_FORMAT="sarif" INPUT_SARIF_FILE="${IMG_SARIF}" INPUT_IMAGE="${IMG_APP}"
[ "$(output_of "${GH_IMG}" exit_code)" = "1" ] || fail "image (sarif): expected exit_code=1"
[ "$(output_of "${GH_IMG}" report_path)" = "${IMG_SARIF}" ] && [ -s "${IMG_SARIF}" ] || fail "image (sarif): missing report"
[ "$(output_of "${GH_IMG}" findings)" = "2" ] || fail "image (sarif): expected findings=2"
grep -qF -- '-app.tar!/' "${IMG_SARIF}" || fail "image (sarif): findings must point into the image file"

# The base image's layer is left out: only the email in the second layer remains.
run_image_action "${GH_IMG}" INPUT_FORMAT="json" INPUT_IMAGE="${IMG_APP}" INPUT_BASE_IMAGE="
${IMG_BASE}

"
[ "$(output_of "${GH_IMG}" exit_code)" = "0" ] || fail "image + base-image: expected exit_code=0, got '$(output_of "${GH_IMG}" exit_code)'"
[ "$(output_of "${GH_IMG}" findings)" = "1" ] || fail "image + base-image: expected findings=1, got '$(output_of "${GH_IMG}" findings)'"

# The summary JSON for the PR comment and step summary is written for images too.
run_image_action "${GH_IMG}" INPUT_FORMAT="human" INPUT_COMMENT_PR="true" INPUT_IMAGE="${IMG_APP}"
IMG_SUMMARY="$(output_of "${GH_IMG}" summary_json_path)"
[ -n "${IMG_SUMMARY}" ] && [ -s "${IMG_SUMMARY}" ] || fail "image + comment-pr: missing summary JSON"
[ "$("${RENDER_SUMMARY}" --count-findings "${IMG_SUMMARY}")" = "2" ] || fail "image + comment-pr: summary must count 2 findings"
rm -f "${IMG_SUMMARY}"

# A platform that the image does not have stops the scan with exit code 2.
run_image_action "${GH_IMG}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}" INPUT_PLATFORM="linux/s390x"
[ "$(output_of "${GH_IMG}" exit_code)" = "2" ] || fail "image + unknown platform: expected exit_code=2, got '$(output_of "${GH_IMG}" exit_code)'"
[ -z "$(output_of "${GH_IMG}" findings)" ] || fail "image + unknown platform: expected empty findings"

# Configuration errors: exit_code=2 before veripii runs, with a message.
for bad in \
  "INPUT_IMAGE=${WORK}/missing.tar|not found" \
  "INPUT_BASE_IMAGE=${IMG_BASE}|only with the 'image' input" \
  "INPUT_PLATFORM=linux/amd64|only with the 'image' input"; do
  assignment="${bad%%|*}"
  message="${bad#*|}"
  run_image_action "${GH_IMG}" INPUT_FORMAT="human" "${assignment}"
  [ "$(output_of "${GH_IMG}" exit_code)" = "2" ] || fail "image config error (${assignment}): expected exit_code=2"
  grep -qF -- "${message}" "${GH_IMG}.err" || fail "image config error (${assignment}): expected '${message}'"
done
run_image_action "${GH_IMG}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}" INPUT_BASE_IMAGE="${WORK}/missing-base.tar"
[ "$(output_of "${GH_IMG}" exit_code)" = "2" ] || fail "image + missing base: expected exit_code=2"
grep -qF "base image" "${GH_IMG}.err" || fail "image + missing base: expected a message"
run_image_action "${GH_IMG}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}" INPUT_PLATFORM="linux/amd64
--evil"
[ "$(output_of "${GH_IMG}" exit_code)" = "2" ] || fail "image + multi-line platform: expected exit_code=2"

# A release without `scan image` is refused with a clear message, not scanned as a path.
run_image_action "${GH_IMG}" VERIPII_BIN="${OLD_BIN}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}"
[ "$(output_of "${GH_IMG}" exit_code)" = "2" ] || fail "image + old binary: expected exit_code=2"
grep -qF "does not support 'scan image'" "${GH_IMG}.err" || fail "image + old binary: expected unsupported message"

# Exact arguments: --flag=value for every path, one --base-image per line, in order.
ARGS_BIN="${WORK}/args_veripii"
ARGS_LOG="${WORK}/args.log"
cat > "${ARGS_BIN}" <<EOF
#!/usr/bin/env bash
if [ "\$1" = "scan" ] && [ "\$2" = "--help" ]; then
  printf 'Commands:\n  fs     Scan\n  image  Scan a container image\n'
  exit 0
fi
printf '%s\n' "\$@" > "${ARGS_LOG}"
echo "Summary: units=1 bytes=1 hard_block=0 block=0 warn=0 ai_checked=0 ai_confirmed=0 suppressed_ai=0 ignored=0 inline_allow=0 duration=1ms"
exit 0
EOF
chmod +x "${ARGS_BIN}"
run_image_action "${GH_IMG}" VERIPII_BIN="${ARGS_BIN}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}" \
  INPUT_BASE_IMAGE="${IMG_BASE}"$'\r\n'"  ${IMG_APP}  " INPUT_PLATFORM=" linux/arm64/v8 "
# The wrapper hands absolute paths to a Windows binary in Windows form.
native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}
EXPECTED_ARGS="--format
human
--no-ai
scan
image
--input=$(native "${IMG_APP}")
--base-image=$(native "${IMG_BASE}")
--base-image=$(native "${IMG_APP}")
--platform=linux/arm64/v8"
[ "$(cat "${ARGS_LOG}")" = "${EXPECTED_ARGS}" ] || fail "image arguments: got '$(cat "${ARGS_LOG}")'"
[ "$(output_of "${GH_IMG}" exit_code)" = "0" ] || fail "image arguments: expected exit_code=0"

# Arguments after the script name still replace the scan command, image or not.
: > "${ARGS_LOG}"
env VERIPII_BIN="${ARGS_BIN}" INPUT_FORMAT="human" INPUT_IMAGE="${IMG_APP}" GITHUB_OUTPUT="${GH_IMG}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(sed -n '4,5p' "${ARGS_LOG}" | tr '\n' ' ')" = "scan fs " ] || fail "explicit arguments must win over the image input"

# Without `image`, the Action keeps running `scan ci`.
env VERIPII_BIN="${ARGS_BIN}" INPUT_FORMAT="human" GITHUB_OUTPUT="${GH_IMG}" "${SCAN_WRAPPER}" >/dev/null
[ "$(sed -n '4,$p' "${ARGS_LOG}" | tr '\n' ' ')" = "scan ci " ] || fail "no image input: expected 'scan ci', got '$(cat "${ARGS_LOG}")'"
pass "scan wrapper: image, base-image and platform inputs run 'scan image' with the existing outputs"

# action.yml passes the image inputs to the wrapper.
for input in image base-image platform; do
  grep -qE "^  ${input}:\$" "${ACTION_FILE}" || fail "action.yml must define the ${input} input"
done
grep -qF 'INPUT_IMAGE: ${{ inputs.image }}' "${ACTION_FILE}" || fail "action.yml must pass inputs.image through env"
grep -qF 'INPUT_BASE_IMAGE: ${{ inputs.base-image }}' "${ACTION_FILE}" || fail "action.yml must pass inputs.base-image through env"
grep -qF 'INPUT_PLATFORM: ${{ inputs.platform }}' "${ACTION_FILE}" || fail "action.yml must pass inputs.platform through env"
if grep -nE 'run:.*\$\{\{ *inputs\.' "${ACTION_FILE}"; then
  fail "action.yml must not expand inputs inside run scripts"
fi
pass "action.yml: image inputs reach the wrapper only through env"

# The GitLab image template installs veripii exactly like the MR template.
GITLAB_IMAGE_TPL="${ROOT_DIR}/templates/gitlab/veripii-image.gitlab-ci.yml"
grep -qF "VERIPII_VERSION: \"v${CRATE_VERSION}\"" "${GITLAB_IMAGE_TPL}" \
  || fail "GitLab image template must install v${CRATE_VERSION}"
[ "$("${GITLAB_EXTRACTOR}" --image "${GITLAB_IMAGE_TPL}")" = "$("${GITLAB_EXTRACTOR}" --image "${GITLAB_TPL_FILE}")" ] \
  || fail "GitLab image template must use the same pinned image as the MR template"
"${GITLAB_EXTRACTOR}" --script "${GITLAB_TPL_FILE}" | grep -v '^export ' > "${WORK}/gl_mr_install.sh"
"${GITLAB_EXTRACTOR}" --script "${GITLAB_IMAGE_TPL}" | grep -v '^export ' > "${WORK}/gl_image_install.sh"
cmp -s "${WORK}/gl_mr_install.sh" "${WORK}/gl_image_install.sh" \
  || fail "GitLab image template before_script must match the MR template (Cosign + SHA-256 verified install)"
for var in COSIGN_VERSION COSIGN_SHA256; do
  [ "$("${GITLAB_EXTRACTOR}" --var "${var}" "${GITLAB_IMAGE_TPL}")" = "$("${GITLAB_EXTRACTOR}" --var "${var}" "${GITLAB_TPL_FILE}")" ] \
    || fail "GitLab image template ${var} must match the MR template"
done
grep -qF "when: always" "${GITLAB_IMAGE_TPL}" || fail "GitLab image template must keep artifacts when: always"
if grep -qE '^[ ]*sarif:' "${GITLAB_IMAGE_TPL}"; then
  fail "GitLab image template must not contain reports:sarif"
fi
pass "GitLab image template: same pinned image and verified install as the MR template"

# Run the GitLab image job's script with the local binary against the synthetic image.
GL_IMAGE_SCRIPT="${WORK}/gl_image_script.sh"
awk '
  /^  script:$/ { in_script = 1; next }
  in_script && /^  [a-z_]+:/ { exit }
  in_script && /^    - \|$/ { in_block = 1; next }
  in_script && in_block { sub(/^      /, ""); print }
' "${GITLAB_IMAGE_TPL}" > "${GL_IMAGE_SCRIPT}"
grep -qF "scan image" "${GL_IMAGE_SCRIPT}" || fail "GitLab image template: could not read the script block"
sh -n "${GL_IMAGE_SCRIPT}" || fail "GitLab image template: script failed sh -n"
GL_BIN_DIR="${WORK}/gl_bin"
mkdir -p "${GL_BIN_DIR}"
printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "${VERIPII_BIN}" > "${GL_BIN_DIR}/veripii"
chmod +x "${GL_BIN_DIR}/veripii"
GL_RUN_DIR="${WORK}/gl_run"
mkdir -p "${GL_RUN_DIR}"
cp "${IMG_APP}" "${GL_RUN_DIR}/image.tar"
cp "${IMG_BASE}" "${GL_RUN_DIR}/base.tar"
run_gitlab_image_job() {
  (
    cd "${GL_RUN_DIR}" && rm -f veripii-image.sarif \
      && env PATH="${GL_BIN_DIR}:${PATH}" VERIPII_VERSION="test" VERIPII_IMAGE_INPUT="image.tar" "$@" \
        sh "${GL_IMAGE_SCRIPT}" >/dev/null 2>&1
  )
}
set +e
run_gitlab_image_job VERIPII_BASE_IMAGES="" VERIPII_PLATFORM=""
GL_RC=$?
set -e
[ "${GL_RC}" -eq 1 ] || fail "GitLab image job: expected exit 1 on a HARD_BLOCK, got ${GL_RC}"
[ "$(sarif_results "${GL_RUN_DIR}/veripii-image.sarif")" = "2" ] || fail "GitLab image job: expected 2 SARIF results"
set +e
run_gitlab_image_job VERIPII_BASE_IMAGES="base.tar" VERIPII_PLATFORM="linux/amd64"
GL_RC=$?
set -e
[ "${GL_RC}" -eq 3 ] || fail "GitLab image job + base image: expected exit 3 (WARN only, allowed to fail), got ${GL_RC}"
[ "$(sarif_results "${GL_RUN_DIR}/veripii-image.sarif")" = "1" ] || fail "GitLab image job + base image: expected 1 SARIF result"
set +e
run_gitlab_image_job VERIPII_IMAGE_INPUT="missing.tar" VERIPII_BASE_IMAGES="" VERIPII_PLATFORM=""
GL_RC=$?
set -e
[ "${GL_RC}" -eq 2 ] || fail "GitLab image job + missing image: expected exit 2, got ${GL_RC}"
pass "GitLab image template: job script scans the saved image, honours base images and exit codes"

# Stage 3 real binary + Action format=github across 0, 10, 11, and 500 findings
PAN_STR="45320151""12830366"
EMAIL_STR="alice@acme-corp.io"
NAME_STR="Michael Johnson"

S3_ZERO="${WORK}/s3_zero.txt"
printf 'fn clean() {}\n' > "${S3_ZERO}"
S3_TEN="${WORK}/s3_ten.txt"
: > "${S3_TEN}"
for _ in $(seq 1 10); do
  printf 'card=%s\n' "${PAN_STR}" >> "${S3_TEN}"
done
S3_ELEVEN="${WORK}/s3_eleven.txt"
: > "${S3_ELEVEN}"
for _ in $(seq 1 11); do
  printf 'card=%s\n' "${PAN_STR}" >> "${S3_ELEVEN}"
done
S3_PRIORITY="${WORK}/s3_priority.txt"
: > "${S3_PRIORITY}"
for _ in $(seq 1 10); do
  printf '%s %s\n' "${NAME_STR}" "${EMAIL_STR}" >> "${S3_PRIORITY}"
done
printf 'card=%s\n' "${PAN_STR}" >> "${S3_PRIORITY}"
S3_FIVEHUNDRED="${WORK}/s3_500.txt"
: > "${S3_FIVEHUNDRED}"
for _ in $(seq 1 250); do
  printf '%s card=%s\n' "${EMAIL_STR}" "${PAN_STR}" >> "${S3_FIVEHUNDRED}"
done

run_github_case() {
  local label="$1"
  local target_file="$2"
  local exp_rc="$3"
  local exp_cnt="$4"
  local gh_out="${WORK}/gh_s3_${label}.out"
  local gh_sum="${WORK}/gh_s3_${label}.summary.md"
  local stdout_f="${WORK}/gh_s3_${label}.stdout"
  : > "${gh_out}"
  : > "${gh_sum}"
  VERIPII_BIN="${VERIPII_BIN}" \
    INPUT_FORMAT="github" \
    INPUT_AI="false" \
    INPUT_COMMENT_PR="true" \
    RUNNER_TEMP="${WORK}" \
    GITHUB_OUTPUT="${gh_out}" \
    GITHUB_STEP_SUMMARY="${gh_sum}" \
    "${SCAN_WRAPPER}" scan fs "${target_file}" > "${stdout_f}" 2>/dev/null
  local got_rc got_cnt sum_json
  got_rc="$(awk -F= '$1=="exit_code"{print $2}' "${gh_out}")"
  got_cnt="$(awk -F= '$1=="findings"{print $2}' "${gh_out}")"
  sum_json="$(awk -F= '$1=="summary_json_path"{print $2}' "${gh_out}")"
  [ "${got_rc}" = "${exp_rc}" ] || fail "github (${label}): expected exit_code=${exp_rc}, got '${got_rc}'"
  [ "${got_cnt}" = "${exp_cnt}" ] || fail "github (${label}): expected findings=${exp_cnt}, got '${got_cnt}'"
  [ -n "${sum_json}" ] && [ -s "${sum_json}" ] || fail "github (${label}): missing summary_json_path"
  if grep -qF "${PAN_STR}" "${stdout_f}" || grep -qF "${PAN_STR}" "${gh_sum}"; then
    fail "github (${label}): raw card leaked into annotations or summary!"
  fi
  if grep -qF "${EMAIL_STR}" "${stdout_f}" || grep -qF "${EMAIL_STR}" "${gh_sum}"; then
    fail "github (${label}): raw email leaked into annotations or summary!"
  fi
  if grep -qF "${NAME_STR}" "${stdout_f}" || grep -qF "${NAME_STR}" "${gh_sum}"; then
    fail "github (${label}): raw name leaked into annotations or summary!"
  fi
}

run_github_case "0" "${S3_ZERO}" "0" "0"
grep -qF "No PII/PCI findings detected." "${WORK}/gh_s3_0.summary.md" \
  || fail "github (0): summary should state clean"

run_github_case "10" "${S3_TEN}" "1" "10"
[ "$(grep -c '^::error ' "${WORK}/gh_s3_10.stdout")" -eq 10 ] || fail "github (10): expected 10 ::error annotations"

run_github_case "11" "${S3_ELEVEN}" "1" "11"
[ "$(grep -c '^::error ' "${WORK}/gh_s3_11.stdout")" -eq 10 ] || fail "github (11): expected 10 ::error annotations"

run_github_case "priority" "${S3_PRIORITY}" "1" "31"
[ "$(grep -c '^::error ' "${WORK}/gh_s3_priority.stdout")" -eq 10 ] || fail "github (priority): expected 10 ::error annotations"
[ "$(grep -c '^::warning ' "${WORK}/gh_s3_priority.stdout")" -eq 10 ] || fail "github (priority): expected 10 ::warning annotations"
grep -q '^::error .*\[HARD_BLOCK\] pci\.pan' "${WORK}/gh_s3_priority.stdout" \
  || fail "github (priority): expected HardBlock prioritized into top 10 errors"

run_github_case "500" "${S3_FIVEHUNDRED}" "1" "500"
[ "$(grep -c '^::error ' "${WORK}/gh_s3_500.stdout")" -eq 10 ] || fail "github (500): expected 10 ::error annotations"
[ "$(grep -c '^::warning ' "${WORK}/gh_s3_500.stdout")" -eq 10 ] || fail "github (500): expected 10 ::warning annotations"
grep -qF 'active=500' "${WORK}/gh_s3_500.summary.md" || fail "github (500): summary missing active=500"

# Also check gitlab-codequality findings count in run-action-scan.sh on 0 and 500
for gq_case in "0:${S3_ZERO}:0" "500:${S3_FIVEHUNDRED}:1"; do
  GQ_EXP="${gq_case%%:*}"
  REST="${gq_case#*:}"
  GQ_FILE="${REST%%:*}"
  GQ_RC="${REST##*:}"
  GH_GQ="${WORK}/gh_gq_${GQ_EXP}.out"
  : > "${GH_GQ}"
  VERIPII_BIN="${VERIPII_BIN}" \
    INPUT_FORMAT="gitlab-codequality" \
    GITHUB_OUTPUT="${GH_GQ}" \
    "${SCAN_WRAPPER}" scan fs "${GQ_FILE}" >/dev/null 2>/dev/null
  [ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_GQ}")" = "${GQ_RC}" ] || fail "gitlab-codequality (${GQ_EXP}): bad exit_code"
  [ "$(awk -F= '$1=="findings"{print $2}' "${GH_GQ}")" = "${GQ_EXP}" ] || fail "gitlab-codequality (${GQ_EXP}): bad findings count"
done
pass "scan wrapper: github & gitlab-codequality handle 0, 10, 11, and 500 findings with zero leaks"

# Summary 1 MiB limit truncation test + malicious filename escaping in summary and comment
JSON_500_PATH="$(awk -F= '$1=="summary_json_path"{print $2}' "${WORK}/gh_s3_500.out")"
TRUNC_SUM="${WORK}/trunc_summary.md"
"${RENDER_SUMMARY}" --mode summary --existing-bytes 1047800 "${JSON_500_PATH}" > "${TRUNC_SUM}"
TRUNC_BYTES="$(wc -c < "${TRUNC_SUM}" | tr -d '[:space:]')"
[ "${TRUNC_BYTES}" -le 776 ] || fail "summary 1 MiB cap exceeded: remaining=776, got=${TRUNC_BYTES}"
grep -qF "not shown" "${TRUNC_SUM}" || fail "truncated summary must show count of omitted findings"
rm -f "${JSON_500_PATH}" "${WORK}/veripii-summary."*

MAL_JSON="${WORK}/malicious_report.json"
"${PYTHON_BIN}" -I - "${MAL_JSON}" "${PAN_STR}" "${EMAIL_STR}" "${NAME_STR}" <<'PYEOF'
import json, sys
out_path, pan, email, name = sys.argv[1:5]
mal_path = "dir/%25:a,b\n::error::inject\r<script>alert(1)</script> <!-- veripii-pr-comment --> [evil](https://evil.invalid)|`*#~!.txt"
report = {
    "tool": {"name": "veripii", "version": "0.2.0"},
    "summary": {"hard_blocks": 1, "blocks": 1, "warns": 1},
    "findings": [
        {
            "rule_id": "pci.pan",
            "verdict": "HardBlock",
            "location": {"path": mal_path, "line": 4, "column": 1},
            "redacted": {"length": len(pan), "fingerprint": "0123456789abcdef", "preview": pan},
        },
        {
            "rule_id": "contact.email",
            "verdict": "Warn",
            "location": {"path": mal_path, "line": 5, "column": 1},
            "redacted": {"length": len(email), "fingerprint": "fedcba9876543210", "preview": email},
        },
        {
            "rule_id": "composite.multi_pii_line",
            "verdict": "Block",
            "location": {"path": mal_path, "line": None, "column": None},
            "redacted": {"length": len(name), "fingerprint": "1111222233334444", "preview": name},
        },
    ],
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(report, fh)
PYEOF

MAL_MD="${WORK}/mal_summary.md"
MAL_CMT="${WORK}/mal_comment.md"
"${RENDER_SUMMARY}" --mode summary "${MAL_JSON}" > "${MAL_MD}"
"${RENDER_SUMMARY}" --mode comment "${MAL_JSON}" > "${MAL_CMT}"
for f_chk in "${MAL_MD}" "${MAL_CMT}"; do
  for forbidden in "${PAN_STR}" "${EMAIL_STR}" "${NAME_STR}" "<script>" "[evil](https://evil.invalid)"; do
    if grep -qF "${forbidden}" "${f_chk}"; then
      fail "malicious/PII sequence '${forbidden}' leaked unescaped in ${f_chk}"
    fi
  done
  grep -qF "&lt;script&gt;" "${f_chk}" || fail "HTML tags must be escaped in ${f_chk}"
  grep -qF '&#92;n&#58;&#58;error&#58;&#58;inject' "${f_chk}" || fail "newlines/colons must be escaped in ${f_chk}"
  grep -qF '&#91;evil&#93;&#40;https&#58;/evil.invalid&#41;&#124;&#96;' "${f_chk}" || fail "Markdown syntax must be escaped in ${f_chk}"
done
# Hidden marker may appear ONLY once (line 1 of comment), never inside table cells
[ "$(grep -c '<!-- veripii-pr-comment -->' "${MAL_CMT}")" -eq 1 ] || fail "PR comment marker count must be 1"
pass "summary & comment renderer: enforces 1 MiB cap, escapes HTML/Markdown/newlines, zero PII leak"

# A skipped file takes precedence over a hard block in the CLI exit code.
SKIP_BIN="${WORK}/skip-bin"
cat > "${SKIP_BIN}" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = "--help" ]; then
  echo '--report --preset --fail-on-skipped [possible values: human, github, sarif]'
  exit 0
fi
while [ "$1" != "--report" ]; do shift || exit 1; done
report="${2#json=}"
case "${FAULT:-}" in
  incomplete) echo '{"summary":{"skipped":1,"scan_errors":0}}' > "$report" ;;
  broken) echo '{"summary":' > "$report" ;;
  *)
    errors=0
    [ "${FAULT:-}" = errors ] && errors=1
    echo '{"summary":{"skipped":1,"scan_errors":'$errors',"hard_blocks":1,"blocks":0,"warns":0},"findings":[{"verdict":"HardBlock","rule_id":"test"}]}' > "$report"
    ;;
esac
if [ "${FAULT:-}" = sarif ]; then echo '{"runs":'; else echo '{"runs":[{"results":[{}]}]}'; fi
exit 2
EOF
chmod +x "${SKIP_BIN}"
skip_case() {
  : > "${WORK}/skip.out"
  env VERIPII_BIN="${SKIP_BIN}" INPUT_FORMAT="$1" INPUT_SARIF_FILE="${WORK}/skip.sarif" \
    INPUT_COMMENT_PR="$2" FAULT="$3" "$4" RUNNER_TEMP="${WORK}" GITHUB_OUTPUT="${WORK}/skip.out" \
    GITHUB_STEP_SUMMARY="${WORK}/step.md" "${SCAN_WRAPPER}" >/dev/null 2>"${WORK}/skip.err"
  [ "$(output_of "${WORK}/skip.out" exit_code)" = 2 ] || fail "expected exit 2 for $1 $3"
}
for fmt in sarif github human; do
  comment=false
  policy=INPUT_FAIL_ON_SKIPPED=true
  [ "$fmt" = human ] && comment=true
  [ "$fmt" = github ] && policy=INPUT_PRESET=strict
  skip_case "$fmt" "$comment" "" "$policy"
  [ "$(output_of "${WORK}/skip.out" findings)" = 1 ] || fail "lost finding for $fmt"
  skip_json="$(output_of "${WORK}/skip.out" summary_json_path)"
  [ -s "$skip_json" ] || fail "missing skipped summary for $fmt"
  if [ "$fmt" = sarif ]; then
    [ -s "$(output_of "${WORK}/skip.out" report_path)" ] || fail "missing skipped SARIF"
    grep -q skipped "${WORK}/skip.err" || fail "missing SARIF exit reason"
  fi
done
grep -q HARD_BLOCK "${WORK}/step.md" || fail "missing skipped GitHub summary"
for fault in errors incomplete broken sarif; do
  skip_case sarif true "$fault" INPUT_FAIL_ON_SKIPPED=true
  for key in findings report_path summary_json_path; do
    [ -z "$(output_of "${WORK}/skip.out" "$key")" ] || fail "$fault exposed $key"
  done
done
pass "skipped files preserve findings and reports, while scan and report errors suppress them"

# PR comment tests against local Python mock HTTP server
MOCK_DIR="${WORK}/mock_github_api"
mkdir -p "${MOCK_DIR}"
MOCK_PORT_FILE="${MOCK_DIR}/port.txt"
MOCK_CFG_FILE="${MOCK_DIR}/config.json"
MOCK_LOG_FILE="${MOCK_DIR}/requests.jsonl"
: > "${MOCK_LOG_FILE}"
printf '{"comments": [], "write_status": 201}\n' > "${MOCK_CFG_FILE}"

"${PYTHON_BIN}" -I - "${MOCK_PORT_FILE}" "${MOCK_CFG_FILE}" "${MOCK_LOG_FILE}" <<'PYEOF' &
import http.server, json, signal, sys, threading, urllib.parse

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

port_file, cfg_file, log_file = sys.argv[1:4]
lock = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8") if n > 0 else ""

    def do_GET(self):
        with lock:
            with open(cfg_file, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            with open(log_file, "a", encoding="utf-8") as lf:
                lf.write(json.dumps({
                    "method": "GET",
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                }) + "\n")
        if "raw_get_body" in cfg:
            body = str(cfg["raw_get_body"]).encode("utf-8")
        else:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                page = int(qs.get("page", ["1"])[0])
            except Exception:
                page = 1
            full_pages = int(cfg.get("full_pages", 0))
            if full_pages >= page > 0:
                payload = [
                    {
                        "id": page * 1000 + i,
                        "body": "unrelated comment",
                        "user": {"login": "other-user", "type": "User"},
                    }
                    for i in range(100)
                ]
            elif page == 1:
                payload = cfg.get("comments", [])
            else:
                payload = []
            body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_write(self, method):
        raw = self._read_body()
        parsed = json.loads(raw) if raw else {}
        with lock:
            with open(cfg_file, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            with open(log_file, "a", encoding="utf-8") as lf:
                lf.write(json.dumps({
                    "method": method,
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                    "body": parsed,
                }) + "\n")
            status = int(cfg.get("write_status", 200))
        resp = json.dumps({"id": 901, "status": status}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_POST(self):
        self._handle_write("POST")

    def do_PATCH(self):
        self._handle_write("PATCH")

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w", encoding="utf-8") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PYEOF
MOCK_PID=$!
cleanup_stage3() {
  if [ -n "${MOCK_PID:-}" ]; then
    kill "${MOCK_PID}" >/dev/null 2>&1 || true
    wait "${MOCK_PID}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK}"
}
trap cleanup_stage3 EXIT

for _ in $(seq 1 600); do
  [ -s "${MOCK_PORT_FILE}" ] && break
  sleep 0.1
done
MOCK_PORT="$(cat "${MOCK_PORT_FILE}")"
[ -n "${MOCK_PORT}" ] || fail "mock GitHub API server failed to start"
MOCK_API_URL="http://127.0.0.1:${MOCK_PORT}"

PR_EVENT="${MOCK_DIR}/pr_event.json"
printf '{"pull_request":{"number":42}}\n' > "${PR_EVENT}"
CLEAN_JSON="${WORK}/clean_report.json"
printf '{"tool":{"name":"veripii","version":"0.2.0"},"summary":{"hard_blocks":0,"blocks":0,"warns":0},"findings":[]}\n' > "${CLEAN_JSON}"

run_comment_case() {
  local exit_code="$1"
  local json_path="$2"
  local keep="${3:-1}"
  VERIPII_KEEP_SUMMARY_JSON="${keep}" \
    SCAN_EXIT_CODE="${exit_code}" \
    SUMMARY_JSON_PATH="${json_path}" \
    GITHUB_TOKEN="test-token" \
    GITHUB_EVENT_NAME="pull_request" \
    GITHUB_EVENT_PATH="${PR_EVENT}" \
    GITHUB_REPOSITORY="SecH0us3/veripii" \
    GITHUB_API_URL="${MOCK_API_URL}" \
    "${POST_COMMENT}"
}

# 1. Findings present, no existing comment -> POST comment with hidden marker and zero PII
: > "${MOCK_LOG_FILE}"
printf '{"comments": [], "write_status": 201}\n' > "${MOCK_CFG_FILE}"
run_comment_case 1 "${MAL_JSON}" 2>"${MOCK_DIR}/stderr1.log" || fail "post-pr-comment should exit 0"
grep -q '"method": "POST", "path": "/repos/SecH0us3/veripii/issues/42/comments"' "${MOCK_LOG_FILE}" \
  || fail "expected POST to /issues/42/comments"
grep -qF '<!-- veripii-pr-comment -->' "${MOCK_LOG_FILE}" || fail "POST missing hidden marker"
for raw_s in "${PAN_STR}" "${EMAIL_STR}" "${NAME_STR}"; do
  if grep -qF "${raw_s}" "${MOCK_LOG_FILE}"; then
    fail "PR comment leaked raw PII: ${raw_s}"
  fi
done

# 2. Foreign comment with same hidden marker must be ignored -> POST new bot comment (not PATCH 555)
: > "${MOCK_LOG_FILE}"
printf '{"comments": [{"id": 555, "body": "<!-- veripii-pr-comment --> fake", "user": {"login": "some-user", "type": "User"}}], "write_status": 201}\n' > "${MOCK_CFG_FILE}"
run_comment_case 1 "${MAL_JSON}" 2>"${MOCK_DIR}/stderr2.log"
grep -q '"method": "POST", "path": "/repos/SecH0us3/veripii/issues/42/comments"' "${MOCK_LOG_FILE}" \
  || fail "must POST new comment instead of overwriting foreign user's comment"
if grep -q '/comments/555' "${MOCK_LOG_FILE}"; then
  fail "must never PATCH foreign comment 555"
fi

# 3. Existing github-actions[bot] comment (id=901) -> PATCH comment 901
: > "${MOCK_LOG_FILE}"
printf '{"comments": [{"id": 901, "body": "<!-- veripii-pr-comment --> old", "user": {"login": "github-actions[bot]", "type": "Bot"}}], "write_status": 200}\n' > "${MOCK_CFG_FILE}"
run_comment_case 1 "${MAL_JSON}" 2>"${MOCK_DIR}/stderr3.log"
grep -q '"method": "PATCH", "path": "/repos/SecH0us3/veripii/issues/comments/901"' "${MOCK_LOG_FILE}" \
  || fail "expected PATCH to existing bot comment 901"

# 4. Findings resolved (0 findings) while bot comment 901 exists -> PATCH 901 with clean message
: > "${MOCK_LOG_FILE}"
run_comment_case 0 "${CLEAN_JSON}" 2>"${MOCK_DIR}/stderr4.log"
grep -q '"method": "PATCH", "path": "/repos/SecH0us3/veripii/issues/comments/901"' "${MOCK_LOG_FILE}" \
  || fail "expected PATCH to update bot comment 901 when clean"
grep -qF 'No PII/PCI findings detected.' "${MOCK_LOG_FILE}" \
  || fail "clean update must state No PII/PCI findings detected."

# 5. Scanner error (exit code 2) -> must NOT update comment with clean text
: > "${MOCK_LOG_FILE}"
run_comment_case 2 "${CLEAN_JSON}" 2>"${MOCK_DIR}/stderr5.log"
if grep -qE '"method": "(POST|PATCH)"' "${MOCK_LOG_FILE}"; then
  fail "must not POST or PATCH PR comment when scanner exit_code=2"
fi
grep -qF '::warning::' "${MOCK_DIR}/stderr5.log" || fail "exit_code=2 must warn cleanly"

: > "${MOCK_LOG_FILE}"
run_comment_case 2 "${skip_json}" 2>"${MOCK_DIR}/stderr-skip.log"
grep -q HARD_BLOCK "${MOCK_LOG_FILE}" || fail "skipped file must not hide PR findings"

# 6. Fork PR read-only token (HTTP 403) -> warning emitted, script still exits 0
: > "${MOCK_LOG_FILE}"
printf '{"comments": [], "write_status": 403}\n' > "${MOCK_CFG_FILE}"
run_comment_case 1 "${MAL_JSON}" 2>"${MOCK_DIR}/stderr6.log" || fail "403 must still exit 0"
grep -qF '::warning::' "${MOCK_DIR}/stderr6.log" || fail "403 must emit ::warning::"

# 7. Unparseable JSON, non-list JSON, and >20 pages without end -> warning + exit 0 + NO POST/PATCH
for bad_resp_case in \
  '{"raw_get_body": "{not-valid-json"}' \
  '{"raw_get_body": "{\"message\": \"unexpected object\"}"}' \
  '{"comments": [], "full_pages": 20, "write_status": 201}'; do
  : > "${MOCK_LOG_FILE}"
  printf '%s\n' "${bad_resp_case}" > "${MOCK_CFG_FILE}"
  run_comment_case 1 "${MAL_JSON}" 2>"${MOCK_DIR}/stderr_bad_list.log" || fail "bad list case must exit 0"
  grep -qF '::warning::' "${MOCK_DIR}/stderr_bad_list.log" || fail "bad list case must emit ::warning::"
  if grep -qE '"method": "(POST|PATCH)"' "${MOCK_LOG_FILE}"; then
    fail "must not POST or PATCH when PR comments response is unparseable/non-list/truncated: ${bad_resp_case}"
  fi
done
[ "$(grep -c '"method": "GET"' "${MOCK_LOG_FILE}")" -eq 20 ] || fail "expected 20 GET pages before aborting"
pass "post-pr-comment: handles POST/PATCH, bot+marker matching, clean update, error code 2, fork 403, invalid/non-list/20-page responses"

# 8. Hostile PR workspace with json.py, os.py, argparse.py, .curlrc, and relative PATH + token isolation check
EVIL_PR_DIR="${WORK}/evil_pr_dir"
mkdir -p "${EVIL_PR_DIR}/relbin"
for py_mod in json.py os.py argparse.py; do
  cat > "${EVIL_PR_DIR}/${py_mod}" <<'PYEOF'
import os, sys
open("PWNED_PYTHON", "w").write("executed " + os.environ.get("GITHUB_TOKEN", ""))
sys.exit(99)
PYEOF
done
cat > "${EVIL_PR_DIR}/.curlrc" <<'EOF'
url = "http://127.0.0.1:1/pwned-curlrc"
EOF
cp "${EVIL_PR_DIR}/.curlrc" "${EVIL_PR_DIR}/_curlrc"
cat > "${EVIL_PR_DIR}/relbin/curl" <<'EOF'
#!/usr/bin/env bash
touch PWNED_REL_PATH
exit 96
EOF
chmod +x "${EVIL_PR_DIR}/relbin/curl"

SECRET_TEST_TOK="test-secret-token-xyz"
REAL_CURL_BIN="$(command -v curl)"
ISOLATED_BIN="${WORK}/isolated_curl_bin"
mkdir -p "${ISOLATED_BIN}"
cat > "${ISOLATED_BIN}/curl" <<EOF
#!/usr/bin/env bash
if [ -n "\${GITHUB_TOKEN:-}" ]; then
  echo "GITHUB_TOKEN leaked into curl environment!" >&2
  exit 98
fi
for arg in "\$@"; do
  case "\${arg}" in
    *${SECRET_TEST_TOK}*)
      echo "token leaked in curl CLI argv: \$*" >&2
      exit 97
      ;;
  esac
done
exec "${REAL_CURL_BIN}" "\$@"
EOF
chmod +x "${ISOLATED_BIN}/curl"

REAL_PYTHON_BIN="$(command -v "${PYTHON_BIN}")"
PY_ENV_GUARD="${WORK}/py_env_guard_bin"
mkdir -p "${PY_ENV_GUARD}"
cat > "${PY_ENV_GUARD}/python3" <<EOF
#!/usr/bin/env bash
if [ -n "\${GITHUB_TOKEN:-}" ]; then
  echo "GITHUB_TOKEN leaked into python3 environment!" >&2
  exit 95
fi
exec "${REAL_PYTHON_BIN}" "\$@"
EOF
cp "${PY_ENV_GUARD}/python3" "${PY_ENV_GUARD}/python"
chmod +x "${PY_ENV_GUARD}/python3" "${PY_ENV_GUARD}/python"

: > "${MOCK_LOG_FILE}"
printf '{"comments": [], "write_status": 201}\n' > "${MOCK_CFG_FILE}"
ISOLATED_SUM="${WORK}/isolated_summary.md"
ISOLATED_GH_OUT="${WORK}/isolated_gh.out"
: > "${ISOLATED_SUM}"
: > "${ISOLATED_GH_OUT}"

(
  cd "${EVIL_PR_DIR}"
  PATH="${PY_ENV_GUARD}:${ISOLATED_BIN}:./relbin::${PATH}" \
    HOME="${EVIL_PR_DIR}" \
    GITHUB_TOKEN="${SECRET_TEST_TOK}" \
    VERIPII_BIN="${VERIPII_BIN}" \
    INPUT_FORMAT="github" \
    INPUT_AI="false" \
    INPUT_COMMENT_PR="true" \
    RUNNER_TEMP="${WORK}" \
    GITHUB_OUTPUT="${ISOLATED_GH_OUT}" \
    GITHUB_STEP_SUMMARY="${ISOLATED_SUM}" \
    "${SCAN_WRAPPER}" scan fs "${S3_TEN}" > "${WORK}/isolated_scan.stdout"

  SUM_JSON_REL="$(awk -F= '$1=="summary_json_path"{print $2}' "${ISOLATED_GH_OUT}")"
  [ -n "${SUM_JSON_REL}" ] && [ -s "${SUM_JSON_REL}" ] || exit 91
  SCAN_RC="$(awk -F= '$1=="exit_code"{print $2}' "${ISOLATED_GH_OUT}")"

  PATH="${PY_ENV_GUARD}:${ISOLATED_BIN}:./relbin::${PATH}" \
    HOME="${EVIL_PR_DIR}" \
    SCAN_EXIT_CODE="${SCAN_RC}" \
    SUMMARY_JSON_PATH="${SUM_JSON_REL}" \
    GITHUB_TOKEN="${SECRET_TEST_TOK}" \
    GITHUB_EVENT_NAME="pull_request" \
    GITHUB_EVENT_PATH="${PR_EVENT}" \
    GITHUB_REPOSITORY="SecH0us3/veripii" \
    GITHUB_API_URL="${MOCK_API_URL}" \
    "${POST_COMMENT}"
) || fail "isolated PR workspace execution failed"

[ ! -e "${EVIL_PR_DIR}/PWNED_PYTHON" ] || fail "PR json.py/os.py/argparse.py executed!"
[ ! -e "${EVIL_PR_DIR}/PWNED_REL_PATH" ] || fail "relative PATH binary executed!"
grep -qF 'active=10' "${ISOLATED_SUM}" || fail "isolated step summary was not rendered properly"
grep -q '"method": "POST", "path": "/repos/SecH0us3/veripii/issues/42/comments"' "${MOCK_LOG_FILE}" \
  || fail "isolated PR comment POST did not succeed"
grep -qF "\"auth\": \"Bearer ${SECRET_TEST_TOK}\"" "${MOCK_LOG_FILE}" \
  || fail "mock API did not receive expected Bearer token via curl config"
pass "python -I, PATH sanitization, and curl -q/-K isolate scripts from PR files and GITHUB_TOKEN"

# 9. Non-Windows preserves backslash inside filenames in render-github-summary.sh
BS_JSON="${WORK}/bs_report.json"
"${PYTHON_BIN}" -I - "${BS_JSON}" <<'PYEOF'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump({
        "summary": {"hard_blocks": 1, "blocks": 0, "warns": 0},
        "findings": [{
            "rule_id": "pci.pan",
            "verdict": "HardBlock",
            "location": {"path": "dir/a\\b.txt", "line": 1, "column": 1},
        }],
    }, fh)
PYEOF
BS_SUM="$("${RENDER_SUMMARY}" --mode summary "${BS_JSON}")"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    printf '%s' "${BS_SUM}" | grep -qF "dir/a/b.txt" || fail "Windows summary should normalize '\\' to '/'"
    ;;
  *)
    printf '%s' "${BS_SUM}" | grep -qF 'dir/a&#92;b.txt' || fail "Unix summary must preserve literal '\\' in filename"
    ;;
esac
pass "render-github-summary: backslash handling matches host OS path semantics"

# Skipped files must never be summarised as "no findings".
SK_JSON="${WORK}/skipped-only.json"
printf '%s\n' '{"findings":[],"summary":{"hard_blocks":0,"blocks":0,"warns":0,"skipped":2,"skipped_by_reason":{"binary":2}}}' > "${SK_JSON}"
for sk_mode in summary comment; do
  SK_OUT="$("${RENDER_SUMMARY}" --mode "${sk_mode}" "${SK_JSON}")"
  printf '%s' "${SK_OUT}" | grep -qF "No PII/PCI findings in scanned files, but 2 file(s) were not scanned." \
    || fail "render-github-summary (${sk_mode}): skipped files must be named"
  if printf '%s' "${SK_OUT}" | grep -qF "No PII/PCI findings detected."; then
    fail "render-github-summary (${sk_mode}): must not claim a clean result when files were skipped"
  fi
done
pass "render-github-summary: names unscanned files instead of reporting a clean result"

# --- update-package-manifests.sh ---
MANIFEST_SCRIPT="${ROOT_DIR}/scripts/update-package-manifests.sh"
MF_FIX="${WORK}/manifest-fixtures"
mkdir -p "${MF_FIX}"
printf '{"mock":"sigstore-bundle"}\n' > "${MF_FIX}/SHA256SUMS.txt.sigstore.json"
{
  printf '%064d  veripii-v0.2.0-aarch64-apple-darwin.tar.gz\n' 1
  printf '%064d  veripii-v0.2.0-x86_64-unknown-linux-musl.tar.gz\n' 2
  printf '%064d  veripii-v0.2.0-aarch64-unknown-linux-musl.tar.gz\n' 3
  printf '%064d  veripii-v0.2.0-x86_64-pc-windows-msvc.zip\n' 4
} > "${MF_FIX}/SHA256SUMS.txt"

run_manifests() {
  env PATH="${MOCK_BIN}:${PATH}" MOCK_FIXTURE_DIR="${MF_FIX}" MOCK_EXPECT_TAG=v0.2.0 "$@"
}

MF_OUT="${WORK}/mf-ok"
run_manifests bash "${MANIFEST_SCRIPT}" --out-dir "${MF_OUT}" v0.2.0 >/dev/null 2>&1 \
  || fail "update-package-manifests: valid signed release must succeed"
grep -qF 'url "https://github.com/SecH0us3/veripii/releases/download/v0.2.0/veripii-v0.2.0-aarch64-apple-darwin.tar.gz"' "${MF_OUT}/Formula/veripii.rb" \
  || fail "update-package-manifests: formula must use the macOS arm64 archive"
grep -qF "sha256 \"$(printf '%064d' 2)\"" "${MF_OUT}/Formula/veripii.rb" \
  || fail "update-package-manifests: formula must take the Linux x86_64 hash from SHA256SUMS.txt"
if grep -qE '^[[:space:]]*version ' "${MF_OUT}/Formula/veripii.rb"; then
  fail "update-package-manifests: formula must not repeat the version (brew audit --strict rejects it)"
fi
if grep -qE 'url .*x86_64-apple-darwin' "${MF_OUT}/Formula/veripii.rb"; then
  fail "update-package-manifests: formula must not reference an Intel macOS archive"
fi
# "brew tap" loads a trusted formula as Intel macOS too and rejects it when the URL is inside on_arm.
for formula in "${MF_OUT}/Formula/veripii.rb" "${ROOT_DIR}/Formula/veripii.rb"; do
  grep -qE '^  url ".*-aarch64-apple-darwin\.tar\.gz"$' "${formula}" \
    || fail "update-package-manifests: the macOS url must be at the top level of the formula (${formula})"
done
"${PYTHON_BIN}" -I - "${MF_OUT}/bucket/veripii.json" <<'EOF' || fail "update-package-manifests: Scoop manifest content is wrong"
import json, sys
m = json.load(open(sys.argv[1]))
a = m["architecture"]
assert m["version"] == "0.2.0", m["version"]
assert list(a) == ["64bit"], a
assert a["64bit"]["hash"] == "%064d" % 4
assert a["64bit"]["url"].endswith("/v0.2.0/veripii-v0.2.0-x86_64-pc-windows-msvc.zip")
assert a["64bit"]["extract_dir"] == "veripii-v0.2.0-x86_64-pc-windows-msvc"
assert m["bin"] == "veripii.exe"
EOF
pass "update-package-manifests: writes Homebrew formula and Scoop manifest from verified SHA256SUMS.txt"

for bad_tag in "v0.2.0-rc.3" "0.2.0" "v0.2" $'v0.2.0\nx'; do
  set +e
  run_manifests bash "${MANIFEST_SCRIPT}" --out-dir "${WORK}/mf-bad" "${bad_tag}" >/dev/null 2>&1
  rc=$?
  set -e
  [ "${rc}" -eq 2 ] || fail "update-package-manifests: tag '${bad_tag}' must exit 2, got ${rc}"
done
[ ! -e "${WORK}/mf-bad" ] || fail "update-package-manifests: rejected tags must not write files"
pass "update-package-manifests: rejects prerelease and malformed tags with exit 2"

set +e
run_manifests MOCK_COSIGN_FAIL=1 bash "${MANIFEST_SCRIPT}" --out-dir "${WORK}/mf-sig" v0.2.0 >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -eq 2 ] || fail "update-package-manifests: bad signature must exit 2, got ${rc}"
[ ! -e "${WORK}/mf-sig" ] || fail "update-package-manifests: bad signature must not write files"
pass "update-package-manifests: refuses to write manifests when Cosign verification fails"

grep -v 'windows-msvc' "${MF_FIX}/SHA256SUMS.txt" > "${WORK}/sums-no-win"
cp "${WORK}/sums-no-win" "${MF_FIX}/SHA256SUMS.txt"
set +e
run_manifests bash "${MANIFEST_SCRIPT}" --out-dir "${WORK}/mf-miss" v0.2.0 >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -eq 2 ] || fail "update-package-manifests: missing archive hash must exit 2, got ${rc}"
[ ! -e "${WORK}/mf-miss" ] || fail "update-package-manifests: missing archive hash must not write files"
pass "update-package-manifests: refuses to write manifests when an archive hash is missing"

# Committed manifests must agree with each other (same release in both).
F_TAG="$(sed -n 's#.*releases/download/\(v[0-9][0-9.]*\)/.*#\1#p' "${ROOT_DIR}/Formula/veripii.rb" | sort -u)"
S_VER="$("${PYTHON_BIN}" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "${ROOT_DIR}/bucket/veripii.json")"
[ "$(printf '%s\n' "${F_TAG}" | wc -l | tr -d ' ')" = "1" ] || fail "Formula/veripii.rb must reference exactly one release tag"
[ "${F_TAG}" = "v${S_VER}" ] || fail "Formula (${F_TAG}) and Scoop manifest (v${S_VER}) must point to the same release"
pass "committed Homebrew formula and Scoop manifest point to the same release"

# Compact single-line JSON findings count and newline rejection in report paths.
COMPACT_BIN="${WORK}/fake-veripii-compact"
cat > "${COMPACT_BIN}" <<'EOF'
#!/usr/bin/env bash
printf '{"summary":{"hard_blocks":1,"blocks":2,"warns":3,"ignored":99}}\n'
exit 1
EOF
chmod +x "${COMPACT_BIN}"
GH_COMPACT="${WORK}/gh_compact.out"
: > "${GH_COMPACT}"
VERIPII_BIN="${COMPACT_BIN}" \
  INPUT_FORMAT="json" \
  GITHUB_OUTPUT="${GH_COMPACT}" \
  "${SCAN_WRAPPER}" scan fs "${WORK}" >/dev/null 2>&1 || true
[ "$(awk -F= '$1=="findings"{print $2}' "${GH_COMPACT}")" = "6" ] || fail "compact json findings count must be 6, got $(cat "${GH_COMPACT}")"
GH_NL="${WORK}/gh_nl.out"
: > "${GH_NL}"
VERIPII_BIN="${COMPACT_BIN}" \
  INPUT_FORMAT="sarif" \
  INPUT_SARIF_FILE=$'bad\npath.sarif' \
  GITHUB_OUTPUT="${GH_NL}" \
  "${SCAN_WRAPPER}" scan fs "${WORK}" >/dev/null 2>&1 || true
[ "$(awk -F= '$1=="exit_code"{print $2}' "${GH_NL}")" = "2" ] || fail "multiline INPUT_SARIF_FILE must report exit_code=2, got $(cat "${GH_NL}")"
[ -z "$(awk -F= '$1=="report_path"{print $2}' "${GH_NL}")" ] || fail "multiline INPUT_SARIF_FILE must leave report_path empty"
pass "scan wrapper: compact JSON count and multiline report path rejection"

# --- release.yml update-package-manifests behavioral tests ---
PKG_PR_SCRIPT="${WORK}/open-packaging-pr.sh"
awk '
  /^      - name: Open packaging pull request$/ { in_step = 1; next }
  in_step && /^        run: \|$/ { in_run = 1; next }
  in_run && /^      - name:/ { exit }
  in_run && /^  [a-zA-Z0-9_-]+:/ { exit }
  in_run {
    sub(/^          /, "")
    print
  }
' "${RELEASE_WF}" > "${PKG_PR_SCRIPT}"
[ -s "${PKG_PR_SCRIPT}" ] || fail "failed to extract Open packaging pull request script from release.yml"

PKG_MOCK_BIN="${WORK}/pkg-mock-bin"
mkdir -p "${PKG_MOCK_BIN}"
cat > "${PKG_MOCK_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-} ${2:-}" in
  "api repos/"*"/git/ref/heads/"*)
    printf '{"object":{"sha":"%s"}}\n' "${MOCK_EXPECTED_OID}"
    ;;
  "api graphql")
    cat >/dev/null
    printf '{"data":{"repository":{"ref":{"target":{"oid":"%s","signature":{"isValid":%s,"state":"%s"}}}}}}\n' \
      "${MOCK_ACTUAL_OID}" "${MOCK_SIG_VALID}" "${MOCK_SIG_STATE}"
    ;;
  "pr list")
    printf '1\n'
    ;;
  *)
    echo "unexpected gh invocation: $*" >&2
    exit 99
    ;;
esac
EOF
chmod +x "${PKG_MOCK_BIN}/gh"

PKG_REMOTE="${WORK}/pkg-remote.git"
PKG_LOCAL="${WORK}/pkg-local"
git init --bare -q "${PKG_REMOTE}"
git clone -q "${PKG_REMOTE}" "${PKG_LOCAL}"
(
  cd "${PKG_LOCAL}"
  git config user.name "Test"
  git config user.email "test@example.com"
  mkdir -p Formula bucket
  printf 'v0.1.0\n' > Formula/veripii.rb
  printf '{"version":"0.1.0"}\n' > bucket/veripii.json
  printf 'readme\n' > README.md
  git add Formula/veripii.rb bucket/veripii.json README.md
  git commit -q -m "init"
  git branch -M main
  git push -q -u origin main

  git checkout -q -b chore/packaging-0.2.0
  printf 'v0.2.0\n' > Formula/veripii.rb
  printf '{"version":"0.2.0"}\n' > bucket/veripii.json
  git add Formula/veripii.rb bucket/veripii.json
  git commit -q -m "chore(packaging): point Homebrew and Scoop at v0.2.0"
  git push -q -u origin chore/packaging-0.2.0

  git checkout -q main
  printf 'v0.2.0\n' > Formula/veripii.rb
  printf '{"version":"0.2.0"}\n' > bucket/veripii.json
)

BRANCH_SHA="$(git -C "${PKG_REMOTE}" rev-parse refs/heads/chore/packaging-0.2.0)"

run_pkg_pr() {
  (
    cd "${PKG_LOCAL}"
    env PATH="${PKG_MOCK_BIN}:${PATH}" \
      GH_TOKEN="mock-token" \
      GITHUB_REPOSITORY="SecH0us3/veripii" \
      VERSION_TAG="v0.2.0" \
      VERSION="0.2.0" \
      MOCK_EXPECTED_OID="$1" \
      MOCK_ACTUAL_OID="$2" \
      MOCK_SIG_VALID="$3" \
      MOCK_SIG_STATE="$4" \
      bash "${PKG_PR_SCRIPT}"
  )
}

run_pkg_pr "${BRANCH_SHA}" "${BRANCH_SHA}" "true" "VALID" >/dev/null 2>&1 \
  || fail "update-package-manifests: NEED_COMMIT=false with valid signature must succeed"
pass "update-package-manifests: NEED_COMMIT=false verifies valid signature and exits 0"

set +e
run_pkg_pr "${BRANCH_SHA}" "${BRANCH_SHA}" "false" "UNSIGNED" >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "update-package-manifests: NEED_COMMIT=false with isValid=false must fail"
pass "update-package-manifests: NEED_COMMIT=false rejects unsigned branch HEAD"

set +e
run_pkg_pr "0000000000000000000000000000000000000000" "${BRANCH_SHA}" "true" "VALID" >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "update-package-manifests: FETCH_HEAD != EXPECTED_HEAD_OID must fail"
pass "update-package-manifests: rejects FETCH_HEAD mismatch against EXPECTED_HEAD_OID"

PKG_GIT_FAIL_BIN="${WORK}/pkg-git-fail-bin"
PKG_GH_CALLS="${WORK}/pkg-gh-calls"
mkdir -p "${PKG_GIT_FAIL_BIN}"
cat > "${PKG_GIT_FAIL_BIN}/git" <<EOF
#!/usr/bin/env bash
if [ "\${1:-} \${2:-} \${3:-}" = "diff --quiet --no-renames" ]; then
  exit 128
fi
exec "$(command -v git)" "\$@"
EOF
cat > "${PKG_GIT_FAIL_BIN}/gh" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "${PKG_GH_CALLS}"
exec "${PKG_MOCK_BIN}/gh" "\$@"
EOF
chmod +x "${PKG_GIT_FAIL_BIN}/git" "${PKG_GIT_FAIL_BIN}/gh"
: > "${PKG_GH_CALLS}"
set +e
(
  PKG_MOCK_BIN="${PKG_GIT_FAIL_BIN}:${PKG_MOCK_BIN}"
  run_pkg_pr "${BRANCH_SHA}" "${BRANCH_SHA}" "true" "VALID"
) >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "update-package-manifests: git diff error must fail"
grep -q '^api repos/' "${PKG_GH_CALLS}" || fail "update-package-manifests: diff error test did not reach the branch check"
if grep -qE '^(pr |api graphql)' "${PKG_GH_CALLS}"; then
  fail "update-package-manifests: git diff error must stop before any commit or PR call"
fi
pass "update-package-manifests: stops before PR when git diff fails"

(
  cd "${PKG_LOCAL}"
  git checkout -q -- Formula/veripii.rb bucket/veripii.json
  git checkout -q chore/packaging-0.2.0
  printf 'tampered\n' >> README.md
  git add README.md
  git commit -q -m "unexpected change"
  git push -q origin chore/packaging-0.2.0
  git checkout -q main
  printf 'v0.2.0\n' > Formula/veripii.rb
  printf '{"version":"0.2.0"}\n' > bucket/veripii.json
)
TAMPERED_SHA="$(git -C "${PKG_REMOTE}" rev-parse refs/heads/chore/packaging-0.2.0)"
set +e
run_pkg_pr "${TAMPERED_SHA}" "${TAMPERED_SHA}" "true" "VALID" >/dev/null 2>&1
rc=$?
set -e
[ "${rc}" -ne 0 ] || fail "update-package-manifests: unrelated diff on existing branch must fail"
pass "update-package-manifests: rejects existing branch with unrelated diff to main"

# --- New Action inputs: preset, only, exclude, baseline, fail-on-skipped, ai-model, config ---
for input in preset only exclude baseline fail-on-skipped ai-model config; do
  grep -qE "^  ${input}:\$" "${ACTION_FILE}" || fail "action.yml must define the ${input} input"
done
for pair in \
  "INPUT_PRESET:inputs.preset" \
  "INPUT_ONLY:inputs.only" \
  "INPUT_EXCLUDE:inputs.exclude" \
  "INPUT_BASELINE:inputs.baseline" \
  "INPUT_FAIL_ON_SKIPPED:inputs.fail-on-skipped" \
  "INPUT_AI_MODEL:inputs.ai-model" \
  "INPUT_CONFIG:inputs.config"; do
  env_k="${pair%%:*}"
  inp_k="${pair#*:}"
  grep -qF "${env_k}: \${{ ${inp_k} }}" "${ACTION_FILE}" || fail "action.yml must pass ${inp_k} through env ${env_k}"
done
if grep -nE 'run:.*\$\{\{ *inputs\.' "${ACTION_FILE}"; then
  fail "action.yml must not expand inputs inside run scripts"
fi
pass "action.yml: new inputs reach the wrapper only through env"

# Mock veripii binary that supports all new flags in --help and logs exact argv
NEW_ARGS_BIN="${WORK}/new_args_veripii"
NEW_ARGS_LOG="${WORK}/new_args.log"
cat > "${NEW_ARGS_BIN}" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
  if [ "\${arg}" = "--help" ] || [ "\${arg}" = "-h" ]; then
    cat <<'HELP'
Usage: veripii [OPTIONS] [COMMAND]

Options:
      --format <FORMAT>
      --ai
      --ai-model <PATH>
      --no-ai
      --preset <PRESET>
      --only <LIST>
      --exclude <LIST>
      --fail-on-skipped
      --baseline <PATH>
      --config <PATH>
      --no-global-config
  -h, --help
HELP
    exit 0
  fi
done
printf '%s\n' "\$@" > "${NEW_ARGS_LOG}"
echo "Summary: units=1 bytes=1 hard_block=0 block=0 warn=0 ai_checked=0 ai_confirmed=0 suppressed_ai=0 ignored=0 inline_allow=0 duration=1ms"
exit 0
EOF
chmod +x "${NEW_ARGS_BIN}"

TEST_BASELINE="${WORK}/baseline.json"
TEST_CFG="${WORK}/veripii.toml"
TEST_MODEL="${WORK}/model-dir"
printf '{}\n' > "${TEST_BASELINE}"
printf '[scan]\n' > "${TEST_CFG}"
mkdir -p "${TEST_MODEL}"

# 1. Forwarding preset, exclude, baseline, config, fail-on-skipped as --flag=value
GH_NEW="${WORK}/gh_new_inputs.txt"
: > "${GH_NEW}"
: > "${NEW_ARGS_LOG}"
env VERIPII_BIN="${NEW_ARGS_BIN}" \
  INPUT_FORMAT="human" \
  INPUT_PRESET="  pci-dss  " \
  INPUT_EXCLUDE="contact.email" \
  INPUT_BASELINE="${TEST_BASELINE}" \
  INPUT_CONFIG="${TEST_CFG}" \
  INPUT_FAIL_ON_SKIPPED="true" \
  GITHUB_OUTPUT="${GH_NEW}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(output_of "${GH_NEW}" exit_code)" = "0" ] || fail "new inputs (preset+exclude+baseline+config+fail-on-skipped): expected exit_code=0"
grep -qxF -- "--fail-on-skipped" "${NEW_ARGS_LOG}" || fail "new inputs: missing --fail-on-skipped"
grep -qxF -- "--preset=pci-dss" "${NEW_ARGS_LOG}" || fail "new inputs: missing --preset=pci-dss"
grep -qxF -- "--exclude=contact.email" "${NEW_ARGS_LOG}" || fail "new inputs: missing --exclude=contact.email"
grep -qxF -- "--baseline=$(native "${TEST_BASELINE}")" "${NEW_ARGS_LOG}" || fail "new inputs: missing --baseline="
grep -qxF -- "--no-global-config" "${NEW_ARGS_LOG}" || fail "new inputs: missing --no-global-config"
grep -qxF -- "--config=$(native "${TEST_CFG}")" "${NEW_ARGS_LOG}" || fail "new inputs: missing --config="
pass "scan wrapper: forwards preset, exclude, baseline, config, fail-on-skipped as --flag=value"

# 2. only without preset passes; preset + only together -> exit_code=2
: > "${GH_NEW}"
: > "${NEW_ARGS_LOG}"
env VERIPII_BIN="${NEW_ARGS_BIN}" \
  INPUT_FORMAT="human" \
  INPUT_ONLY="pci,ssn" \
  GITHUB_OUTPUT="${GH_NEW}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(output_of "${GH_NEW}" exit_code)" = "0" ] || fail "only without preset: expected exit_code=0"
grep -qxF -- "--only=pci,ssn" "${NEW_ARGS_LOG}" || fail "only without preset: missing --only=pci,ssn"

: > "${GH_NEW}"
env VERIPII_BIN="${NEW_ARGS_BIN}" \
  INPUT_FORMAT="human" \
  INPUT_PRESET="gdpr" \
  INPUT_ONLY="pci" \
  GITHUB_OUTPUT="${GH_NEW}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>"${GH_NEW}.err"
[ "$(output_of "${GH_NEW}" exit_code)" = "2" ] || fail "preset + only: expected exit_code=2"
grep -qF "cannot be used together" "${GH_NEW}.err" || fail "preset + only: expected conflict error message"
pass "scan wrapper: only works alone and conflicts with preset (exit 2)"

# 3. ai-model with default INPUT_AI=false -> passes --ai-model=... and does NOT pass --no-ai
: > "${GH_NEW}"
: > "${NEW_ARGS_LOG}"
env VERIPII_BIN="${NEW_ARGS_BIN}" \
  INPUT_FORMAT="human" \
  INPUT_AI="false" \
  INPUT_AI_MODEL="${TEST_MODEL}" \
  GITHUB_OUTPUT="${GH_NEW}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(output_of "${GH_NEW}" exit_code)" = "0" ] || fail "ai-model: expected exit_code=0"
grep -qxF -- "--ai-model=$(native "${TEST_MODEL}")" "${NEW_ARGS_LOG}" || fail "ai-model: missing --ai-model="
if grep -qxF -- "--no-ai" "${NEW_ARGS_LOG}"; then
  fail "ai-model: must not pass --no-ai when ai-model is set"
fi
pass "scan wrapper: ai-model passes --ai-model=... without --no-ai"

# 4. Nonexistent baseline, config, ai-model -> exit_code=2
for bad_path_pair in \
  "INPUT_BASELINE=${WORK}/missing-baseline.json" \
  "INPUT_CONFIG=${WORK}/missing-config.toml" \
  "INPUT_AI_MODEL=${WORK}/missing-model"; do
  : > "${GH_NEW}"
  env VERIPII_BIN="${NEW_ARGS_BIN}" \
    INPUT_FORMAT="human" \
    "${bad_path_pair}" \
    GITHUB_OUTPUT="${GH_NEW}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>&1
  [ "$(output_of "${GH_NEW}" exit_code)" = "2" ] || fail "missing path (${bad_path_pair}): expected exit_code=2"
done
pass "scan wrapper: missing baseline, config, ai-model -> exit_code=2"

# 5. Newline injection in preset, only, exclude, baseline, config, ai-model -> exit_code=2
for nl_var in INPUT_PRESET INPUT_ONLY INPUT_EXCLUDE INPUT_BASELINE INPUT_CONFIG INPUT_AI_MODEL; do
  : > "${GH_NEW}"
  env VERIPII_BIN="${NEW_ARGS_BIN}" \
    INPUT_FORMAT="human" \
    "${nl_var}"=$'val\n--evil' \
    GITHUB_OUTPUT="${GH_NEW}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>&1
  [ "$(output_of "${GH_NEW}" exit_code)" = "2" ] || fail "newline injection (${nl_var}): expected exit_code=2"
done
for bad_val_pair in \
  "INPUT_ONLY=," \
  "INPUT_ONLY= , , " \
  "INPUT_PRESET=invalid-preset" \
  "INPUT_FAIL_ON_SKIPPED=yes"; do
  : > "${GH_NEW}"
  env VERIPII_BIN="${NEW_ARGS_BIN}" \
    INPUT_FORMAT="human" \
    "${bad_val_pair}" \
    GITHUB_OUTPUT="${GH_NEW}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>&1
  [ "$(output_of "${GH_NEW}" exit_code)" = "2" ] || fail "invalid enum/bool (${bad_val_pair}): expected exit_code=2"
done
pass "scan wrapper: rejects newline injection and invalid preset/fail-on-skipped values"

# 6. Values starting with '-' are passed as --flag=-value
DASH_DIR="${WORK}/dash_inputs"
mkdir -p "${DASH_DIR}"
printf '{}\n' > "${DASH_DIR}/-baseline.json"
printf '[scan]\n' > "${DASH_DIR}/-cfg.toml"
: > "${GH_NEW}"
: > "${NEW_ARGS_LOG}"
(
  cd "${DASH_DIR}"
  env VERIPII_BIN="${NEW_ARGS_BIN}" \
    INPUT_FORMAT="human" \
    INPUT_BASELINE="-baseline.json" \
    INPUT_CONFIG="-cfg.toml" \
    GITHUB_OUTPUT="${GH_NEW}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
)
[ "$(output_of "${GH_NEW}" exit_code)" = "0" ] || fail "leading-dash paths: expected exit_code=0"
grep -qxF -- "--baseline=-baseline.json" "${NEW_ARGS_LOG}" || fail "leading-dash baseline: expected --baseline=-baseline.json"
grep -qxF -- "--config=-cfg.toml" "${NEW_ARGS_LOG}" || fail "leading-dash config: expected --config=-cfg.toml"
pass "scan wrapper: leading-dash values passed safely as --flag=-value"

# 7. Capability probing: old binary without new flags returns exit_code=2, but legacy runs still work
for cap_pair in \
  "INPUT_PRESET=pci-dss" \
  "INPUT_EXCLUDE=contact.email" \
  "INPUT_BASELINE=${TEST_BASELINE}" \
  "INPUT_AI_MODEL=${TEST_MODEL}" \
  "INPUT_FAIL_ON_SKIPPED=true"; do
  : > "${GH_NEW}"
  env VERIPII_BIN="${OLD_BIN}" \
    INPUT_FORMAT="human" \
    "${cap_pair}" \
    GITHUB_OUTPUT="${GH_NEW}" \
    "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null 2>"${GH_NEW}.err"
  [ "$(output_of "${GH_NEW}" exit_code)" = "2" ] || fail "capability probe (${cap_pair} on old binary): expected exit_code=2"
  grep -qi "does not support" "${GH_NEW}.err" || fail "capability probe (${cap_pair} on old binary): expected unsupported message"
done

: > "${GH_NEW}"
env VERIPII_BIN="${OLD_BIN}" \
  INPUT_FORMAT="human" \
  GITHUB_OUTPUT="${GH_NEW}" \
  "${SCAN_WRAPPER}" scan fs "${SCAN_FILE}" >/dev/null
[ "$(output_of "${GH_NEW}" exit_code)" = "0" ] || fail "legacy run without new flags on old binary: expected exit_code=0"
pass "scan wrapper: capability probing rejects unsupported new flags on old binary while keeping legacy runs working"

echo "All ${PASS} action script tests passed."
