#!/usr/bin/env bash
set -uo pipefail

unset GITHUB_TOKEN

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

: "${VERIPII_BIN:?VERIPII_BIN is required}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT_FORMAT="${INPUT_FORMAT:-human}"
INPUT_AI="${INPUT_AI:-false}"
INPUT_WARN_EXIT_CODE="${INPUT_WARN_EXIT_CODE:-false}"
INPUT_SARIF_FILE="${INPUT_SARIF_FILE:-veripii.sarif}"
INPUT_COMMENT_PR="${INPUT_COMMENT_PR:-false}"

INPUT_IMAGE="${INPUT_IMAGE:-}"
INPUT_BASE_IMAGE="${INPUT_BASE_IMAGE:-}"
INPUT_PLATFORM="${INPUT_PLATFORM:-}"
INPUT_PRESET="${INPUT_PRESET:-}"
INPUT_ONLY="${INPUT_ONLY:-}"
INPUT_EXCLUDE="${INPUT_EXCLUDE:-}"
INPUT_BASELINE="${INPUT_BASELINE:-}"
INPUT_FAIL_ON_SKIPPED="${INPUT_FAIL_ON_SKIPPED:-false}"
INPUT_AI_MODEL="${INPUT_AI_MODEL:-}"
INPUT_CONFIG="${INPUT_CONFIG:-}"

NEEDS_GITHUB_FMT=0
NEEDS_CQ_FMT=0
NEEDS_REPORT_FLAG=0
[ "${INPUT_FORMAT}" = "github" ] && NEEDS_GITHUB_FMT=1 && NEEDS_REPORT_FLAG=1
[ "${INPUT_FORMAT}" = "gitlab-codequality" ] && NEEDS_CQ_FMT=1
# SARIF and Code Quality list at most --max-findings-per-file findings of a
# rule per file; the `findings` output is counted from the JSON summary.
case "${INPUT_FORMAT}" in sarif|gitlab-codequality) NEEDS_REPORT_FLAG=1 ;; esac
[ "${INPUT_COMMENT_PR}" = "true" ] && NEEDS_REPORT_FLAG=1

write_outputs() {
  local exit_code="$1"
  local findings="$2"
  local report_path="$3"
  local summary_json_path="${4:-}"
  case "${report_path}${summary_json_path}" in
    *$'\n'*|*$'\r'*)
      echo "error: report paths must not contain newlines" >&2
      exit 2
      ;;
  esac
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      printf 'exit_code=%s\n' "${exit_code}"
      printf 'findings=%s\n' "${findings}"
      printf 'report_path=%s\n' "${report_path}"
      printf 'summary_json_path=%s\n' "${summary_json_path}"
    } >> "${GITHUB_OUTPUT}"
  fi
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "${s}"
}

# An absolute path goes to a Windows binary in Windows form (/d/a/x -> D:\a\x);
# relative paths work as given everywhere.
native_path() {
  case "$1" in
    /*)
      if command -v cygpath >/dev/null 2>&1; then
        cygpath -w "$1"
        return
      fi
      ;;
  esac
  printf '%s' "$1"
}

# Fails the step with exit code 2 (written to the outputs) and the given message.
config_error() {
  echo "Error: $*" >&2
  write_outputs 2 "" "" ""
  exit 0
}

case "${INPUT_SARIF_FILE}" in
  *$'\n'*|*$'\r'*) config_error "'sarif-file' must be a single line." ;;
esac

for _pair in \
  "preset:INPUT_PRESET" \
  "only:INPUT_ONLY" \
  "exclude:INPUT_EXCLUDE" \
  "baseline:INPUT_BASELINE" \
  "ai-model:INPUT_AI_MODEL" \
  "config:INPUT_CONFIG"; do
  _name="${_pair%%:*}"
  _var="${_pair#*:}"
  _val="${!_var}"
  case "${_val}" in
    *$'\n'*|*$'\r'*) config_error "'${_name}' must be a single line." ;;
  esac
  printf -v "${_var}" '%s' "$(trim "${_val}")"
done

case "${INPUT_FAIL_ON_SKIPPED}" in
  "") INPUT_FAIL_ON_SKIPPED="false" ;;
  true|false) ;;
  *$'\n'*|*$'\r'*) config_error "'fail-on-skipped' must be 'true' or 'false'." ;;
  *) config_error "'fail-on-skipped' must be 'true' or 'false', got '${INPUT_FAIL_ON_SKIPPED}'." ;;
esac

if [ -n "${INPUT_PRESET}" ]; then
  case "${INPUT_PRESET}" in
    pci-dss|gdpr|hipaa|strict) ;;
    *) config_error "invalid 'preset' value '${INPUT_PRESET}'; expected one of: pci-dss, gdpr, hipaa, strict." ;;
  esac
fi

if [ -n "${INPUT_PRESET}" ] && [ -n "${INPUT_ONLY}" ]; then
  config_error "'preset' and 'only' cannot be used together; use 'exclude' to refine a preset."
fi

if [ -n "${INPUT_BASELINE}" ] && [ ! -f "${INPUT_BASELINE}" ]; then
  config_error "baseline file '${INPUT_BASELINE}' not found."
fi

if [ -n "${INPUT_CONFIG}" ] && [ ! -f "${INPUT_CONFIG}" ]; then
  config_error "config file '${INPUT_CONFIG}' not found."
fi

if [ -n "${INPUT_AI_MODEL}" ] && [ ! -e "${INPUT_AI_MODEL}" ]; then
  config_error "ai-model path '${INPUT_AI_MODEL}' not found."
fi

# Arguments after the script name replace the scan command (used by tests and
# verify-release.yml). Otherwise the Action scans the image named by the `image`
# input, or the pull request range with `scan ci`.
if [ "$#" -gt 0 ]; then
  SCAN_ARGS=("$@")
else
  INPUT_IMAGE="$(trim "${INPUT_IMAGE}")"
  INPUT_PLATFORM="$(trim "${INPUT_PLATFORM}")"
  BASE_IMAGES=()
  if [ -n "${INPUT_BASE_IMAGE}" ]; then
    while IFS= read -r line || [ -n "${line}" ]; do
      line="$(trim "${line%$'\r'}")"
      [ -n "${line}" ] && BASE_IMAGES+=("${line}")
    done <<< "${INPUT_BASE_IMAGE}"
  fi

  if [ -z "${INPUT_IMAGE}" ]; then
    if [ "${#BASE_IMAGES[@]}" -gt 0 ] || [ -n "${INPUT_PLATFORM}" ]; then
      config_error "'base-image' and 'platform' apply only with the 'image' input."
    fi
    SCAN_ARGS=("scan" "ci")
  else
    case "${INPUT_IMAGE}${INPUT_PLATFORM}" in
      *$'\n'*|*$'\r'*) config_error "'image' and 'platform' must be a single line." ;;
    esac
    [ -e "${INPUT_IMAGE}" ] \
      || config_error "image '${INPUT_IMAGE}' not found. Save it first, for example: docker save -o image.tar <name>"
    for base in "${BASE_IMAGES[@]+"${BASE_IMAGES[@]}"}"; do
      case "${base}" in
        *$'\r'*) config_error "'base-image' lines must not contain a carriage return." ;;
      esac
      [ -e "${base}" ] || config_error "base image '${base}' not found."
    done

    # Releases up to v0.4.0 have no `scan image`; stop with a clear message
    # instead of letting `scan` read "image" as a path.
    SCAN_HELP="$("${VERIPII_BIN}" scan --help 2>&1 | tr -d '\r' || true)"
    if ! printf '%s\n' "${SCAN_HELP}" | grep -Eq '^[[:space:]]+image[[:space:]]'; then
      config_error "selected veripii binary does not support 'scan image'. Set the Action 'version' to a release with it."
    fi

    # `--flag=value` keeps a value that starts with '-' from being read as a flag.
    SCAN_ARGS=("scan" "image" "--input=$(native_path "${INPUT_IMAGE}")")
    for base in "${BASE_IMAGES[@]+"${BASE_IMAGES[@]}"}"; do
      SCAN_ARGS+=("--base-image=$(native_path "${base}")")
    done
    if [ -n "${INPUT_PLATFORM}" ]; then
      SCAN_ARGS+=("--platform=${INPUT_PLATFORM}")
    fi
  fi
fi

NEEDS_PRESET_FLAG=0
NEEDS_EXCLUDE_FLAG=0
NEEDS_BASELINE_FLAG=0
NEEDS_AI_MODEL_FLAG=0
NEEDS_FAIL_SKIPPED_FLAG=0
[ -n "${INPUT_PRESET}" ] && NEEDS_PRESET_FLAG=1
[ -n "${INPUT_EXCLUDE}" ] && NEEDS_EXCLUDE_FLAG=1
[ -n "${INPUT_BASELINE}" ] && NEEDS_BASELINE_FLAG=1
[ -n "${INPUT_AI_MODEL}" ] && NEEDS_AI_MODEL_FLAG=1
[ "${INPUT_FAIL_ON_SKIPPED}" = "true" ] && NEEDS_FAIL_SKIPPED_FLAG=1

# Only probe capabilities when newer features are requested so legacy binaries
# (e.g. v0.1.0) with default or legacy options continue behaving identically.
if [ "${NEEDS_GITHUB_FMT}" -eq 1 ] || [ "${NEEDS_CQ_FMT}" -eq 1 ] || [ "${NEEDS_REPORT_FLAG}" -eq 1 ] \
  || [ "${NEEDS_PRESET_FLAG}" -eq 1 ] || [ "${NEEDS_EXCLUDE_FLAG}" -eq 1 ] \
  || [ "${NEEDS_BASELINE_FLAG}" -eq 1 ] || [ "${NEEDS_AI_MODEL_FLAG}" -eq 1 ] \
  || [ "${NEEDS_FAIL_SKIPPED_FLAG}" -eq 1 ]; then
  HELP_OUT="$("${VERIPII_BIN}" --help 2>&1 || true)"
  HELP_FLAT="$(printf '%s' "${HELP_OUT}" | tr '\r\n\t' '   ' | tr -s ' ')"

  if [ "${NEEDS_GITHUB_FMT}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq 'possible values:[^]]*[:, ]github([],])'; then
    echo "Error: selected veripii binary does not support '--format github'. Upgrade Action 'version' to a release with Stage 3 support." >&2
    write_outputs 2 "" "" ""
    exit 0
  fi

  if [ "${NEEDS_CQ_FMT}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq 'possible values:[^]]*[:, ]gitlab-codequality([],])'; then
    echo "Error: selected veripii binary does not support '--format gitlab-codequality'. Upgrade Action 'version' to a release with Stage 3 support." >&2
    write_outputs 2 "" "" ""
    exit 0
  fi

  if [ "${NEEDS_REPORT_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -qF -- '--report'; then
    echo "Error: selected veripii binary does not support '--report' required for step summary / PR comment. Upgrade Action 'version' to a release with Stage 3 support." >&2
    write_outputs 2 "" "" ""
    exit 0
  fi

  if [ "${NEEDS_PRESET_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq '(^| )--preset([ =<,]|$)'; then
    config_error "selected veripii binary does not support '--preset'. Upgrade Action 'version' to a release with preset support."
  fi

  if [ "${NEEDS_EXCLUDE_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq '(^| )--exclude([ =<,]|$)'; then
    config_error "selected veripii binary does not support '--exclude'. Upgrade Action 'version' to a release with '--exclude' support."
  fi

  if [ "${NEEDS_BASELINE_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq '(^| )--baseline([ =<,]|$)'; then
    config_error "selected veripii binary does not support '--baseline'. Upgrade Action 'version' to a release with baseline support."
  fi

  if [ "${NEEDS_AI_MODEL_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq '(^| )--ai-model([ =<,]|$)'; then
    config_error "selected veripii binary does not support '--ai-model'. Upgrade Action 'version' to a release with '--ai-model' support."
  fi

  if [ "${NEEDS_FAIL_SKIPPED_FLAG}" -eq 1 ] && ! printf '%s' "${HELP_FLAT}" | grep -Eq '(^| )--fail-on-skipped([ =<,]|$)'; then
    config_error "selected veripii binary does not support '--fail-on-skipped'. Upgrade Action 'version' to a release with '--fail-on-skipped' support."
  fi
fi

FLAGS=(--format "${INPUT_FORMAT}")
if [ -n "${INPUT_AI_MODEL}" ]; then
  FLAGS+=("--ai-model=$(native_path "${INPUT_AI_MODEL}")")
elif [ "${INPUT_AI}" = "true" ]; then
  FLAGS+=(--ai)
else
  FLAGS+=(--no-ai)
fi
if [ "${INPUT_WARN_EXIT_CODE}" = "true" ]; then
  FLAGS+=(--warn-exit-code)
fi
if [ "${INPUT_FAIL_ON_SKIPPED}" = "true" ]; then
  FLAGS+=(--fail-on-skipped)
fi
if [ -n "${INPUT_PRESET}" ]; then
  FLAGS+=("--preset=${INPUT_PRESET}")
fi
if [ -n "${INPUT_ONLY}" ]; then
  FLAGS+=("--only=${INPUT_ONLY}")
fi
if [ -n "${INPUT_EXCLUDE}" ]; then
  FLAGS+=("--exclude=${INPUT_EXCLUDE}")
fi
if [ -n "${INPUT_BASELINE}" ]; then
  FLAGS+=("--baseline=$(native_path "${INPUT_BASELINE}")")
fi
if [ -n "${INPUT_CONFIG}" ]; then
  FLAGS+=("--config=$(native_path "${INPUT_CONFIG}")")
fi

parse_findings_count() {
  local fmt="$1"
  local file="$2"
  [ -s "${file}" ] || return 0
  case "${fmt}" in
    human)
      awk '
        /^Summary: / {
          hb = ""; b = ""; w = ""
          for (i = 1; i <= NF; i++) {
            if ($i ~ /^hard_block=[0-9]+$/) { split($i, a, "="); hb = a[2] }
            else if ($i ~ /^block=[0-9]+$/) { split($i, a, "="); b = a[2] }
            else if ($i ~ /^warn=[0-9]+$/) { split($i, a, "="); w = a[2] }
          }
          if (hb != "" && b != "" && w != "") last = hb + b + w
        }
        END { if (last != "") print last }
      ' "${file}"
      ;;
    json)
      awk '
        {
          if (match($0, /"hard_blocks":[[:space:]]*[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); hb = s
          }
          if (match($0, /"blocks":[[:space:]]*[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); b = s
          }
          if (match($0, /"warns":[[:space:]]*[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); w = s
          }
        }
        END { if (hb != "" && b != "" && w != "") print hb + b + w }
      ' "${file}"
      ;;
    jsonl)
      awk '
        /"type":"summary"/ {
          hb = ""; b = ""; w = ""
          if (match($0, /"hard_blocks":[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); hb = s
          }
          if (match($0, /"blocks":[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); b = s
          }
          if (match($0, /"warns":[0-9]+/)) {
            s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); w = s
          }
          if (hb != "" && b != "" && w != "") last = hb + b + w
        }
        END { if (last != "") print last }
      ' "${file}"
      ;;
    markdown)
      awk '
        /\*\*Hard Blocks:\*\*/ {
          line = $0
          if (match(line, /\*\*Hard Blocks:\*\* [0-9]+/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); hb = s
          }
          if (match(line, /\*\*Blocks:\*\* [0-9]+/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); b = s
          }
          if (match(line, /\*\*Warns:\*\* [0-9]+/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); w = s
          }
        }
        END { if (hb != "" && b != "" && w != "") print hb + b + w }
      ' "${file}"
      ;;
    html)
      awk '
        /Hard Block: <strong>[0-9]+<\/strong>/ {
          line = $0
          if (match(line, /Hard Block: <strong>[0-9]+<\/strong>/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); hb = s
          }
          if (match(line, /\| Block: <strong>[0-9]+<\/strong>/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); b = s
          }
          if (match(line, /\| Warn: <strong>[0-9]+<\/strong>/)) {
            s = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); w = s
          }
        }
        END { if (hb != "" && b != "" && w != "") print hb + b + w }
      ' "${file}"
      ;;
    sarif)
      awk '
        BEGIN { has_results = 0; count = 0 }
        /"results"[[:space:]]*:[[:space:]]*\[/ { has_results = 1 }
        has_results && /"level"[[:space:]]*:[[:space:]]*"(error|warning)"/ { count++ }
        END { if (has_results) print count }
      ' "${file}"
      ;;
    gitlab-codequality)
      awk '
        BEGIN { seen = 0; count = 0 }
        /^[[:space:]]*\[/ { seen = 1 }
        seen && /"severity"[[:space:]]*:[[:space:]]*"(blocker|critical|minor)"/ { count++ }
        END { if (seen) print count }
      ' "${file}"
      ;;
    *)
      ;;
  esac
}

REPORT_PATH=""
FINDINGS=""
SUMMARY_JSON_OUT=""
OUT_TMP="$(mktemp)"
JSON_TMP=""

cleanup_temps() {
  rm -f "${OUT_TMP}"
  if [ -z "${SUMMARY_JSON_OUT:-}" ] && [ -n "${JSON_TMP}" ]; then
    rm -f "${JSON_TMP}"
  fi
}
trap cleanup_temps EXIT

if [ "${NEEDS_REPORT_FLAG}" -eq 1 ]; then
  TMP_BASE="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
  if command -v cygpath >/dev/null 2>&1; then
    TMP_BASE="$(cygpath -u "${TMP_BASE}")"
  fi
  TMP_BASE="${TMP_BASE%/}"
  mkdir -p "${TMP_BASE}" || {
    echo "Failed to create temporary report directory: ${TMP_BASE}" >&2
    write_outputs 2 "" "" ""
    exit 0
  }
  JSON_TMP="$(mktemp "${TMP_BASE}/veripii-summary.XXXXXX")" || {
    echo "Failed to allocate temporary summary report file in ${TMP_BASE}" >&2
    write_outputs 2 "" "" ""
    exit 0
  }
  JSON_REPORT_ARG="${JSON_TMP}"
  if command -v cygpath >/dev/null 2>&1; then
    JSON_REPORT_ARG="$(cygpath -w "${JSON_TMP}")"
  fi
  FLAGS+=(--report "json=${JSON_REPORT_ARG}")
fi

if [ "${INPUT_FORMAT}" = "sarif" ]; then
  if ! (: > "${INPUT_SARIF_FILE}") 2>/dev/null; then
    echo "Failed to open SARIF report path for writing: ${INPUT_SARIF_FILE}" >&2
    EXIT_CODE=2
  else
    "${VERIPII_BIN}" "${FLAGS[@]}" "${SCAN_ARGS[@]}" > "${INPUT_SARIF_FILE}"
    EXIT_CODE=$?
    if [ "${EXIT_CODE}" -ne 2 ] && [ -s "${INPUT_SARIF_FILE}" ]; then
      REPORT_PATH="${INPUT_SARIF_FILE}"
      if [ -n "${JSON_TMP}" ] && [ -s "${JSON_TMP}" ]; then
        FINDINGS="$("${SCRIPT_DIR}/render-github-summary.sh" --count-findings "${JSON_TMP}" 2>/dev/null || true)"
      else
        FINDINGS="$(parse_findings_count "sarif" "${INPUT_SARIF_FILE}")"
      fi
    else
      if [ "${EXIT_CODE}" -eq 0 ] || [ "${EXIT_CODE}" -eq 1 ] || [ "${EXIT_CODE}" -eq 3 ]; then
        EXIT_CODE=2
      fi
      REPORT_PATH=""
      FINDINGS=""
    fi
  fi
else
  "${VERIPII_BIN}" "${FLAGS[@]}" "${SCAN_ARGS[@]}" > "${OUT_TMP}"
  EXIT_CODE=$?
  cat "${OUT_TMP}"
  if [ -n "${JSON_TMP}" ] && [ -s "${JSON_TMP}" ]; then
    if [ "${EXIT_CODE}" -ne 2 ]; then
      FINDINGS="$("${SCRIPT_DIR}/render-github-summary.sh" --count-findings "${JSON_TMP}" 2>/dev/null || true)"
    fi
    if [ "${NEEDS_GITHUB_FMT}" -eq 1 ] && [ "${EXIT_CODE}" -ne 2 ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      EXISTING_BYTES=0
      if [ -f "${GITHUB_STEP_SUMMARY}" ]; then
        EXISTING_BYTES="$(wc -c < "${GITHUB_STEP_SUMMARY}" | tr -d '[:space:]')"
      fi
      if ! "${SCRIPT_DIR}/render-github-summary.sh" --mode summary --existing-bytes "${EXISTING_BYTES}" "${JSON_TMP}" >> "${GITHUB_STEP_SUMMARY}"; then
        echo "Failed to write GitHub step summary to ${GITHUB_STEP_SUMMARY}" >&2
        EXIT_CODE=2
        FINDINGS=""
      fi
    fi
  elif [ "${EXIT_CODE}" -ne 2 ]; then
    FINDINGS="$(parse_findings_count "${INPUT_FORMAT}" "${OUT_TMP}")"
  fi
fi

if [ "${INPUT_COMMENT_PR}" = "true" ] && [ "${EXIT_CODE}" -ne 2 ] && [ -n "${JSON_TMP}" ] && [ -s "${JSON_TMP}" ]; then
  SUMMARY_JSON_OUT="${JSON_TMP}"
fi

write_outputs "${EXIT_CODE}" "${FINDINGS}" "${REPORT_PATH}" "${SUMMARY_JSON_OUT}"
