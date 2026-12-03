#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RENDER_SCRIPT="${SCRIPT_DIR}/render-github-summary.sh"

find_python() {
  local candidate
  for candidate in python3 python; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -c 'import json, sys' >/dev/null 2>&1; then
        printf '%s\n' "${candidate}"
        return 0
      fi
    fi
  done
  return 1
}

cleanup_temp_summary() {
  if [ "${VERIPII_KEEP_SUMMARY_JSON:-0}" = "1" ]; then
    return 0
  fi
  if [ -n "${SUMMARY_JSON_PATH:-}" ] && [ -f "${SUMMARY_JSON_PATH}" ]; then
    rm -f "${SUMMARY_JSON_PATH}" || true
  fi
}
trap cleanup_temp_summary EXIT

SCAN_EXIT_CODE="${SCAN_EXIT_CODE:-}"
SUMMARY_JSON_PATH="${SUMMARY_JSON_PATH:-}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
GITHUB_EVENT_PATH="${GITHUB_EVENT_PATH:-}"
GITHUB_EVENT_NAME="${GITHUB_EVENT_NAME:-}"
GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
VERIPII_BOT_LOGIN="${VERIPII_BOT_LOGIN:-github-actions[bot]}"

if [ "${GITHUB_EVENT_NAME}" = "pull_request_target" ]; then
  echo "::warning::pull_request_target must not be used for PR scanning; skipping PR comment." >&2
  exit 0
fi

if [ "${SCAN_EXIT_CODE}" = "2" ]; then
  echo "::warning::veripii exited with code 2 (scan or report error); skipping PR comment update." >&2
  exit 0
fi

if [ -z "${SUMMARY_JSON_PATH}" ] || [ ! -s "${SUMMARY_JSON_PATH}" ]; then
  echo "::warning::veripii summary JSON report is missing or empty; skipping PR comment update." >&2
  exit 0
fi

if [ -z "${GITHUB_TOKEN}" ] || [ -z "${GITHUB_REPOSITORY}" ] || [ -z "${GITHUB_EVENT_PATH}" ] || [ ! -f "${GITHUB_EVENT_PATH}" ]; then
  echo "::warning::Missing GitHub token, repository, or event payload; skipping PR comment update." >&2
  exit 0
fi

PYTHON_BIN="$(find_python)" || {
  echo "::warning::Python 3 is unavailable; skipping PR comment update." >&2
  exit 0
}

WORK_COMMENT="$(mktemp)" || {
  echo "::warning::Failed to allocate temporary workspace for PR comment; skipping PR comment update." >&2
  exit 0
}
cleanup_all() {
  rm -f "${WORK_COMMENT}" "${WORK_COMMENT}.md" "${WORK_COMMENT}.payload" "${WORK_COMMENT}.resp" || true
  cleanup_temp_summary
}
trap cleanup_all EXIT

if ! "${RENDER_SCRIPT}" --mode comment "${SUMMARY_JSON_PATH}" > "${WORK_COMMENT}.md"; then
  echo "::warning::Failed to render PR comment body; skipping PR comment update." >&2
  exit 0
fi

FINDINGS_COUNT=""
if ! FINDINGS_COUNT="$("${RENDER_SCRIPT}" --count-findings "${SUMMARY_JSON_PATH}")"; then
  echo "::warning::Failed to read findings count from JSON report; skipping PR comment update." >&2
  exit 0
fi

PR_NUMBER="$(
  "${PYTHON_BIN}" - "${GITHUB_EVENT_PATH}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        ev = json.load(fh)
    pr = ev.get("pull_request")
    if isinstance(pr, dict) and isinstance(pr.get("number"), int):
        print(pr["number"])
    elif isinstance(ev.get("issue"), dict) and isinstance(ev["issue"].get("number"), int) and "pull_request" in ev["issue"]:
        print(ev["issue"]["number"])
except Exception:
    pass
PYEOF
)"

if [ -z "${PR_NUMBER}" ]; then
  # Not a pull_request event (e.g. direct push) — nothing to comment on.
  exit 0
fi

API_BASE="${GITHUB_API_URL%/}"
AUTH_HEADER="Authorization: Bearer ${GITHUB_TOKEN}"
ACCEPT_HEADER="Accept: application/vnd.github+json"
API_VER_HEADER="X-GitHub-Api-Version: 2022-11-28"

http_request() {
  local method="$1"
  local url="$2"
  local body_file="${3:-}"
  local out_file="$4"
  local status

  if [ -n "${body_file}" ]; then
    status="$(curl -sS -o "${out_file}" -w '%{http_code}' -X "${method}" \
      -H "${AUTH_HEADER}" \
      -H "${ACCEPT_HEADER}" \
      -H "${API_VER_HEADER}" \
      -H "Content-Type: application/json" \
      --data-binary @- \
      "${url}" < "${body_file}" 2>/dev/null)" || return 1
  else
    status="$(curl -sS -o "${out_file}" -w '%{http_code}' -X "${method}" \
      -H "${AUTH_HEADER}" \
      -H "${ACCEPT_HEADER}" \
      -H "${API_VER_HEADER}" \
      "${url}" 2>/dev/null)" || return 1
  fi
  printf '%s' "${status}"
}

EXISTING_COMMENT_ID=""
PAGE=1
while [ "${PAGE}" -le 20 ]; do
  LIST_URL="${API_BASE}/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments?per_page=100&page=${PAGE}"
  if ! STATUS="$(http_request GET "${LIST_URL}" "" "${WORK_COMMENT}.resp")"; then
    echo "::warning::Failed to query PR comments from GitHub API; inline annotations and job summary are unaffected." >&2
    exit 0
  fi
  if [ "${STATUS}" -lt 200 ] || [ "${STATUS}" -ge 300 ]; then
    echo "::warning::GitHub API returned HTTP ${STATUS} when listing PR comments (fork PRs have read-only tokens); inline annotations and job summary are unaffected." >&2
    exit 0
  fi

  MATCH_AND_COUNT="$(
    "${PYTHON_BIN}" - "${WORK_COMMENT}.resp" "${VERIPII_BOT_LOGIN}" <<'PYEOF'
import json, sys
MARKER = "<!-- veripii-pr-comment -->"
bot_login = sys.argv[2]
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        comments = json.load(fh)
    if not isinstance(comments, list):
        print("0|")
        sys.exit(0)
    found_id = ""
    for c in comments:
        if not isinstance(c, dict):
            continue
        user = c.get("user") or {}
        body = c.get("body") or ""
        if MARKER in body and user.get("type") == "Bot" and user.get("login") == bot_login:
            cid = c.get("id")
            if cid is not None:
                found_id = str(cid)
                break
    print(f"{len(comments)}|{found_id}")
except Exception:
    print("0|")
PYEOF
  )"
  PAGE_COUNT="${MATCH_AND_COUNT%%|*}"
  EXISTING_COMMENT_ID="${MATCH_AND_COUNT#*|}"
  if [ -n "${EXISTING_COMMENT_ID}" ]; then
    break
  fi
  if [ "${PAGE_COUNT}" -lt 100 ]; then
    break
  fi
  PAGE=$((PAGE + 1))
done

# If clean and no prior bot comment exists, do not create a new empty comment.
if [ "${FINDINGS_COUNT}" -eq 0 ] && [ -z "${EXISTING_COMMENT_ID}" ]; then
  exit 0
fi

if ! "${PYTHON_BIN}" - "${WORK_COMMENT}.md" "${WORK_COMMENT}.payload" <<'PYEOF'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as src:
    body = src.read()
with open(sys.argv[2], "w", encoding="utf-8") as dst:
    json.dump({"body": body}, dst)
PYEOF
then
  echo "::warning::Failed to serialize PR comment payload; skipping PR comment update." >&2
  exit 0
fi

if [ -n "${EXISTING_COMMENT_ID}" ]; then
  TARGET_URL="${API_BASE}/repos/${GITHUB_REPOSITORY}/issues/comments/${EXISTING_COMMENT_ID}"
  METHOD="PATCH"
else
  TARGET_URL="${API_BASE}/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments"
  METHOD="POST"
fi

if ! WRITE_STATUS="$(http_request "${METHOD}" "${TARGET_URL}" "${WORK_COMMENT}.payload" "${WORK_COMMENT}.resp")"; then
  echo "::warning::Failed to send PR comment (${METHOD}); inline annotations and job summary are unaffected." >&2
  exit 0
fi

if [ "${WRITE_STATUS}" -lt 200 ] || [ "${WRITE_STATUS}" -ge 300 ]; then
  echo "::warning::Could not post or update PR comment (HTTP ${WRITE_STATUS}; fork PR tokens are read-only or pull-requests: write is missing). Inline annotations and job summary are unaffected." >&2
  exit 0
fi

exit 0
