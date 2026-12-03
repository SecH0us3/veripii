#!/usr/bin/env bash
set -euo pipefail

DEFAULT_TEMPLATE="templates/gitlab/veripii.gitlab-ci.yml"
MODE=""
VAR_NAME=""
TEMPLATE="${GITLAB_TEMPLATE:-${DEFAULT_TEMPLATE}}"

usage() {
  echo "Usage: $0 (--image | --var <NAME> | --script) [template_path]" >&2
  exit 2
}

[ "$#" -ge 1 ] || usage

case "$1" in
  --image|--script)
    MODE="${1#--}"
    if [ "$#" -eq 2 ]; then
      TEMPLATE="$2"
    elif [ "$#" -ne 1 ]; then
      usage
    fi
    ;;
  --var)
    if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
      usage
    fi
    MODE="var"
    VAR_NAME="$2"
    if [[ ! "${VAR_NAME}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      echo "Invalid variable name: ${VAR_NAME}" >&2
      exit 2
    fi
    if [ "$#" -eq 3 ]; then
      TEMPLATE="$3"
    fi
    ;;
  *)
    usage
    ;;
esac

if [ ! -f "${TEMPLATE}" ] || [ ! -r "${TEMPLATE}" ]; then
  echo "Missing or unreadable GitLab template: ${TEMPLATE}" >&2
  exit 2
fi

awk -v mode="${MODE}" -v var_key="${VAR_NAME}" '
BEGIN {
  SQ = "\047"
  sec = ""
  sec_indent = -1
  in_block = 0
  item_indent = -1
  block_indent = -1
  image_name = ""
  var_count = 0
  bs_count = 0
  has_before_script = 0
}

function indent_of(s,    n) {
  n = 0
  while (substr(s, n + 1, 1) == " ") {
    n++
  }
  return n
}

function trim(s) {
  sub(/^[ \t]+/, "", s)
  sub(/[ \t]+$/, "", s)
  return s
}

function strip_comment(s,    i, ch, quote) {
  quote = ""
  for (i = 1; i <= length(s); i++) {
    ch = substr(s, i, 1)
    if (quote != "") {
      if (ch == quote) {
        quote = ""
      } else if (quote == "\"" && ch == "\\") {
        i++
      }
    } else {
      if (ch == "\"" || ch == SQ) {
        quote = ch
      } else if (ch == "#" && (i == 1 || substr(s, i - 1, 1) == " " || substr(s, i - 1, 1) == "\t")) {
        return substr(s, 1, i - 1)
      }
    }
  }
  return s
}

function unquote(s,    n, c1, cn) {
  s = trim(strip_comment(s))
  n = length(s)
  if (n >= 2) {
    c1 = substr(s, 1, 1)
    cn = substr(s, n, 1)
    if ((c1 == "\"" && cn == "\"") || (c1 == SQ && cn == SQ)) {
      return substr(s, 2, n - 2)
    }
  }
  return s
}

function shell_quote(s) {
  gsub(/\047/, "\047\\\047\047", s)
  return SQ s SQ
}

{
  line = $0
  sub(/\r$/, "", line)

  if (in_block == 1) {
    if (line ~ /^[ \t]*$/) {
      if (block_indent >= 0) {
        bs_lines[++bs_count] = ""
      }
      next
    }
    ind = indent_of(line)
    if (block_indent < 0) {
      if (ind <= item_indent) {
        in_block = 0
      } else {
        block_indent = ind
      }
    }
    if (in_block == 1) {
      if (ind >= block_indent) {
        bs_lines[++bs_count] = substr(line, block_indent + 1)
        next
      }
      in_block = 0
    }
  }

  if (line ~ /^[ \t]*(#.*)?$/) {
    next
  }

  ind = indent_of(line)
  rest = substr(line, ind + 1)

  if (sec != "" && ind <= sec_indent) {
    sec = ""
    sec_indent = -1
  }

  if (sec == "") {
    if (rest ~ /^image:[ \t]*(#.*)?$/) {
      sec = "image"
      sec_indent = ind
      next
    }
    if (rest ~ /^image:[ \t]*[^ \t#]/) {
      val = rest
      sub(/^image:[ \t]*/, "", val)
      image_name = unquote(val)
      next
    }
    if (rest ~ /^variables:[ \t]*(#.*)?$/) {
      sec = "variables"
      sec_indent = ind
      next
    }
    if (rest ~ /^before_script:[ \t]*(#.*)?$/) {
      sec = "before_script"
      sec_indent = ind
      has_before_script = 1
      next
    }
    next
  }

  if (sec == "image") {
    if (rest ~ /^name:[ \t]*/) {
      val = rest
      sub(/^name:[ \t]*/, "", val)
      image_name = unquote(val)
    }
    next
  }

  if (sec == "variables") {
    if (rest ~ /^[A-Za-z_][A-Za-z0-9_]*:[ \t]*/) {
      pos = index(rest, ":")
      k = substr(rest, 1, pos - 1)
      v = unquote(substr(rest, pos + 1))
      if (!(k in var_seen)) {
        var_seen[k] = 1
        var_order[++var_count] = k
      }
      vars[k] = v
    }
    next
  }

  if (sec == "before_script") {
    if (rest ~ /^-[ \t]+/ || rest ~ /^-[ \t]*(#.*)?$/) {
      after_dash = rest
      sub(/^-[ \t]*/, "", after_dash)
      after_dash_nc = trim(strip_comment(after_dash))
      if (after_dash_nc ~ /^[|>][+-]?$/) {
        in_block = 1
        item_indent = ind
        block_indent = -1
        next
      }
      cmd = unquote(after_dash)
      if (cmd != "") {
        bs_lines[++bs_count] = cmd
      }
    }
    next
  }
}

END {
  if (mode == "image") {
    if (image_name == "") {
      print "Missing image.name in GitLab template" > "/dev/stderr"
      exit 2
    }
    print image_name
    exit 0
  }

  if (mode == "var") {
    if (!(var_key in vars) || vars[var_key] == "") {
      printf "Missing variable %s in GitLab template\n", var_key > "/dev/stderr"
      exit 2
    }
    print vars[var_key]
    exit 0
  }

  if (mode == "script") {
    if (!("COSIGN_VERSION" in vars) || vars["COSIGN_VERSION"] == "") {
      print "Missing COSIGN_VERSION in GitLab template" > "/dev/stderr"
      exit 2
    }
    if (!("COSIGN_SHA256" in vars) || vars["COSIGN_SHA256"] == "") {
      print "Missing COSIGN_SHA256 in GitLab template" > "/dev/stderr"
      exit 2
    }
    if (has_before_script != 1 || bs_count == 0) {
      print "Missing before_script in GitLab template" > "/dev/stderr"
      exit 2
    }

    print "set -eu"
    print ": \"${VERIPII_VERSION:?VERIPII_VERSION must be set}\""
    for (i = 1; i <= var_count; i++) {
      k = var_order[i]
      if (k != "VERIPII_VERSION") {
        printf "export %s=%s\n", k, shell_quote(vars[k])
      }
    }
    for (i = 1; i <= bs_count; i++) {
      print bs_lines[i]
    }
    exit 0
  }
}
' "${TEMPLATE}"
