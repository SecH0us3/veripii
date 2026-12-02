#!/usr/bin/env bash
set -uo pipefail

: "${VERIPII_BIN:?VERIPII_BIN is required}"

INPUT_FORMAT="${INPUT_FORMAT:-human}"
INPUT_AI="${INPUT_AI:-false}"
INPUT_WARN_EXIT_CODE="${INPUT_WARN_EXIT_CODE:-false}"
INPUT_SARIF_FILE="${INPUT_SARIF_FILE:-veripii.sarif}"

if [ "$#" -gt 0 ]; then
  SCAN_ARGS=("$@")
else
  SCAN_ARGS=("scan" "ci")
fi

FLAGS=(--format "${INPUT_FORMAT}")
if [ "${INPUT_AI}" = "true" ]; then
  FLAGS+=(--ai)
else
  FLAGS+=(--no-ai)
fi
if [ "${INPUT_WARN_EXIT_CODE}" = "true" ]; then
  FLAGS+=(--warn-exit-code)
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
        /"hard_blocks":[[:space:]]*[0-9]+/ {
          line = $0; gsub(/[^0-9]/, "", line); hb = line
        }
        /"blocks":[[:space:]]*[0-9]+/ {
          line = $0; gsub(/[^0-9]/, "", line); b = line
        }
        /"warns":[[:space:]]*[0-9]+/ {
          line = $0; gsub(/[^0-9]/, "", line); w = line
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
    *)
      ;;
  esac
}

REPORT_PATH=""
FINDINGS=""
OUT_TMP="$(mktemp)"
trap 'rm -f "${OUT_TMP}"' EXIT

if [ "${INPUT_FORMAT}" = "sarif" ]; then
  if ! (: > "${INPUT_SARIF_FILE}") 2>/dev/null; then
    echo "Failed to open SARIF report path for writing: ${INPUT_SARIF_FILE}" >&2
    EXIT_CODE=2
  else
    "${VERIPII_BIN}" "${FLAGS[@]}" "${SCAN_ARGS[@]}" > "${INPUT_SARIF_FILE}"
    EXIT_CODE=$?
    if [ "${EXIT_CODE}" -ne 2 ] && [ -s "${INPUT_SARIF_FILE}" ]; then
      REPORT_PATH="${INPUT_SARIF_FILE}"
      FINDINGS="$(parse_findings_count "sarif" "${INPUT_SARIF_FILE}")"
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
  FINDINGS="$(parse_findings_count "${INPUT_FORMAT}" "${OUT_TMP}")"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    printf 'exit_code=%s\n' "${EXIT_CODE}"
    printf 'findings=%s\n' "${FINDINGS}"
    printf 'report_path=%s\n' "${REPORT_PATH}"
  } >> "${GITHUB_OUTPUT}"
fi
