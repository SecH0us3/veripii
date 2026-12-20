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

HAS_BASE_DIR=0
EXPECT_VAL=0
PASS_THROUGH=0
ARGS=()
for arg in "$@"; do
  if [ "${EXPECT_VAL}" -eq 1 ]; then
    ARGS+=("${arg}")
    EXPECT_VAL=0
    continue
  fi
  if [ "${PASS_THROUGH}" -eq 0 ]; then
    case "${arg}" in
      --)
        PASS_THROUGH=1
        ARGS+=("${arg}")
        continue
        ;;
      --base-dir)
        HAS_BASE_DIR=1
        ARGS+=("${arg}")
        EXPECT_VAL=1
        continue
        ;;
      --base-dir=*)
        HAS_BASE_DIR=1
        ARGS+=("${arg}")
        continue
        ;;
      --mode|--max-bytes|--existing-bytes)
        ARGS+=("${arg}")
        EXPECT_VAL=1
        continue
        ;;
      --mode=*|--max-bytes=*|--existing-bytes=*|--count-findings|--check-skipped|--sarif|-h|--help)
        ARGS+=("${arg}")
        continue
        ;;
    esac
  fi
  case "${arg}" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*)
      ARGS+=("${arg}")
      ;;
    *)
      ARGS+=("${ORIG_PWD}/${arg}")
      ;;
  esac
done

if [ "${HAS_BASE_DIR}" -eq 0 ]; then
  ARGS+=("--base-dir" "${ORIG_PWD}")
fi

cd "${SCRIPT_DIR}"

find_python() {
  local candidate
  for candidate in python3 python; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -I -c 'import json, sys' >/dev/null 2>&1; then
        printf '%s\n' "${candidate}"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON_BIN="$(find_python)" || {
  echo "Python 3 is required to render veripii summary/comment from JSON report" >&2
  exit 2
}

exec "${PYTHON_BIN}" -I - ${ARGS[@]+"${ARGS[@]}"} <<'PYEOF'
import argparse
import json
import os
import sys

MARKER = "<!-- veripii-pr-comment -->"
DEFAULT_SUMMARY_MAX_BYTES = 1048576  # 1 MiB GitHub step summary limit
DEFAULT_COMMENT_MAX_BYTES = 65536    # GitHub issue/PR comment limit

_SEVERITY_RANK = {
    "HardBlock": 0,
    "Block": 1,
    "Warn": 2,
}

_SEVERITY_LABEL = {
    "HardBlock": "HARD_BLOCK",
    "Block": "BLOCK",
    "Warn": "WARN",
}

_HTML_AND_MD_MAP = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "`": "&#96;",
    "|": "&#124;",
    "\\": "&#92;",
    "[": "&#91;",
    "]": "&#93;",
    "(": "&#40;",
    ")": "&#41;",
    "*": "&#42;",
    "_": "&#95;",
    "~": "&#126;",
    "#": "&#35;",
    "!": "&#33;",
    ":": "&#58;",
}


def escape_md_html(text: str) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            out.append("&#92;n")
        elif ch == "\r":
            out.append("&#92;r")
        elif ch == "\t":
            out.append(" ")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        elif ch in _HTML_AND_MD_MAP:
            out.append(_HTML_AND_MD_MAP[ch])
        else:
            out.append(ch)
    return "".join(out)


def normalize_display_path(raw_path: str, base_dir: str) -> str:
    if raw_path.startswith("<") and raw_path.endswith(">"):
        return raw_path
    cwd = base_dir
    try:
        canon_cwd = os.path.realpath(cwd)
    except OSError:
        canon_cwd = cwd
    candidate = raw_path
    if os.path.isabs(raw_path):
        try:
            rel = os.path.relpath(raw_path, cwd)
            if not rel.startswith(".."):
                candidate = rel
        except ValueError:
            pass
        if candidate == raw_path:
            try:
                rel2 = os.path.relpath(raw_path, canon_cwd)
                if not rel2.startswith(".."):
                    candidate = rel2
            except ValueError:
                pass
    slash = candidate.replace("\\", "/") if os.name == "nt" else candidate
    has_leading_slash = slash.startswith("/")
    parts = [seg for seg in slash.split("/") if seg not in ("", ".")]
    if not parts:
        return "/" if has_leading_slash else slash
    joined = "/".join(parts)
    return f"/{joined}" if has_leading_slash else joined


def utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def truncate_utf8_bytes(s: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = s.encode("utf-8")
    if len(raw) <= max_bytes:
        return s
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def active_findings_and_counts(data: dict, base_dir: str) -> tuple[list[dict], int, int, int]:
    raw_findings = data.get("findings") or []
    active = []
    hb = b = w = 0
    for f in raw_findings:
        verdict = f.get("verdict")
        if verdict not in _SEVERITY_RANK:
            continue
        if verdict == "HardBlock":
            hb += 1
        elif verdict == "Block":
            b += 1
        else:
            w += 1
        loc = f.get("location") or {}
        path = normalize_display_path(str(loc.get("path") or ""), base_dir)
        line = loc.get("line")
        col = loc.get("column")
        rule_id = str(f.get("rule_id") or "")
        active.append(
            {
                "verdict": verdict,
                "label": _SEVERITY_LABEL[verdict],
                "rule_id": rule_id,
                "path": path,
                "line": line if isinstance(line, int) and line >= 1 else None,
                "col": col if isinstance(col, int) and col >= 1 else 0,
            }
        )
    active.sort(
        key=lambda item: (
            _SEVERITY_RANK[item["verdict"]],
            item["path"],
            item["line"] if item["line"] is not None else 0,
            item["col"],
            item["rule_id"],
        )
    )
    summary = data.get("summary") or {}
    if all(isinstance(summary.get(k), int) for k in ("hard_blocks", "blocks", "warns")):
        hb = summary["hard_blocks"]
        b = summary["blocks"]
        w = summary["warns"]
    return active, hb, b, w


def render_markdown(mode: str, data: dict, max_bytes: int, existing_bytes: int, base_dir: str) -> str:
    budget = max(0, max_bytes - max(0, existing_bytes))
    if budget == 0:
        return ""

    active, hb, b, w = active_findings_and_counts(data, base_dir)
    # Counted from the summary: past --max-findings-per-file, findings are
    # counted but not listed.
    total = max(len(active), hb + b + w)
    err_total = hb + b
    omitted = (data.get("summary") or {}).get("omitted_findings")

    lines = []
    if mode == "comment":
        lines.append(MARKER)
        lines.append("### veripii PII/PCI Scan")
    else:
        lines.append("## veripii PII/PCI Scan")
    lines.append("")

    if total == 0:
        summary = data.get("summary") or {}
        skipped = summary.get("skipped")
        if isinstance(skipped, int) and not isinstance(skipped, bool) and skipped > 0:
            lines.append(
                f"No PII/PCI findings in scanned files, but {skipped} file(s) were not scanned."
            )
        else:
            lines.append("No PII/PCI findings detected.")
        lines.append("")
        out = "\n".join(lines)
        return truncate_utf8_bytes(out, budget)

    lines.append(
        f"- **Summary:** `hard_block={hb}` | `block={b}` | `warn={w}` | `active={total}`"
    )
    if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0:
        lines.append(
            f"- **Not listed:** {omitted} findings over the per-file limit (`--max-findings-per-file`); they are counted above."
        )
    if mode == "summary" and (err_total > 10 or w > 10):
        lines.append(
            "- **Annotations:** GitHub inline annotations are capped at 10 errors and 10 warnings (highest severity first); remaining findings appear below."
        )
    lines.append("")

    table_header = "| Severity | Rule | File | Line |\n| :--- | :--- | :--- | :--- |\n"
    prefix = "\n".join(lines) + "\n" + table_header

    rows = []
    for item in active:
        rule_esc = escape_md_html(item["rule_id"])
        path_esc = escape_md_html(item["path"])
        line_str = str(item["line"]) if item["line"] is not None else "-"
        rows.append(f"| `{item['label']}` | {rule_esc} | {path_esc} | {line_str} |\n")

    if utf8_len(prefix) >= budget:
        # Budget too tiny for full header + table; return concise clean note within budget.
        fallback_prefix = f"{MARKER}\n" if mode == "comment" else ""
        msg = f"{fallback_prefix}veripii: {total} finding(s) detected (hard_block={hb}, block={b}, warn={w}; truncated to size limit).\n"
        return truncate_utf8_bytes(msg, budget)

    parts = [prefix]
    used = utf8_len(prefix)
    shown = 0
    truncated = False

    for idx, row in enumerate(rows):
        rem = total - (idx + 1)
        footer = (
            f"\n_Showing {idx + 1} of {total} finding(s); {rem} finding(s) not shown (summary size limit reached)._\n"
            if rem > 0
            else ""
        )
        row_bytes = utf8_len(row)
        footer_bytes = utf8_len(footer)
        if used + row_bytes + footer_bytes <= budget:
            parts.append(row)
            used += row_bytes
            shown = idx + 1
        else:
            truncated = True
            break

    if truncated:
        omitted = total - shown
        if shown == 0:
            # Remove empty table header if zero rows could fit with footer.
            clean_head = "\n".join(lines) + "\n\n"
            footer = f"_Showing 0 of {total} finding(s); {omitted} finding(s) not shown (summary size limit reached)._\n"
            candidate = clean_head + footer
            return truncate_utf8_bytes(candidate, budget)
        footer = f"\n_Showing {shown} of {total} finding(s); {omitted} finding(s) not shown (summary size limit reached)._\n"
        parts.append(footer)

    out = "".join(parts)
    if utf8_len(out) > budget:
        return truncate_utf8_bytes(out, budget)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Render zero-leak GitHub step summary or PR comment from veripii JSON report")
    parser.add_argument("json_report", help="Path to veripii JSON report")
    parser.add_argument("--mode", choices=["summary", "comment"], default="summary")
    parser.add_argument("--max-bytes", type=int, default=None)
    parser.add_argument("--existing-bytes", type=int, default=0)
    parser.add_argument("--base-dir", default=os.getcwd(), help="Base working directory for path normalization")
    parser.add_argument("--count-findings", action="store_true", help="Print active findings count and exit")
    parser.add_argument("--check-skipped", action="store_true", help="Require a complete report with skips and no scan errors")
    parser.add_argument("--sarif", help="Also validate the SARIF output for a skipped-file failure")
    args = parser.parse_args()

    with open(args.json_report, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    if args.check_skipped:
        summary = data["summary"]
        for key in ("hard_blocks", "blocks", "warns", "skipped", "scan_errors"):
            if type(summary[key]) is not int or summary[key] < 0:
                return 2
        if not summary["skipped"] or summary["scan_errors"] or not isinstance(data["findings"], list):
            return 2
        if args.sarif:
            with open(args.sarif, encoding="utf-8") as fh:
                runs = json.load(fh)["runs"]
            if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0]["results"], list):
                return 2
        return 0

    if args.count_findings:
        _, hb, b, w = active_findings_and_counts(data, args.base_dir)
        print(hb + b + w)
        return 0

    max_bytes = args.max_bytes
    if max_bytes is None:
        max_bytes = DEFAULT_COMMENT_MAX_BYTES if args.mode == "comment" else DEFAULT_SUMMARY_MAX_BYTES

    rendered = render_markdown(args.mode, data, max_bytes, args.existing_bytes, args.base_dir)
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF
