#!/usr/bin/env bash
# Fails when the architecture pages miss a part of the code they describe:
# a crate, a container format, a scan unit kind, a command or a `scan`
# subcommand. Names are read from the source, so nothing needs to be built.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
docs="$root/docs/architecture"
missing=0

# Variants of `enum <name> {` in a file, one per line.
variants() {
    awk -v name="$2" '
        $0 ~ "enum " name " \\{" { inside = 1; next }
        inside && /^}/ { exit }
        inside && match($0, /^    [A-Z][A-Za-z0-9]*/) {
            print substr($0, RSTART + 4, RLENGTH - 4)
        }
    ' "$1"
}

kebab() {
    sed -E 's/([a-z0-9])([A-Z])/\1-\2/g' | tr '[:upper:]' '[:lower:]'
}

# Every name read from stdin must appear in the page as a whole word.
expect() {
    local page="$1" what="$2" name
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if ! grep -Eq "(^|[^A-Za-z0-9_-])${name}([^A-Za-z0-9_-]|$)" "$docs/$page"; then
            echo "docs/architecture/$page does not mention $what '$name'" >&2
            missing=1
        fi
    done
}

# check <page> <what> <names>: the names must not be empty, and each must be on the page.
check() {
    if [ -z "$3" ]; then
        echo "check-architecture: found no $2 in the source; update this script" >&2
        exit 2
    fi
    expect "$1" "$2" <<<"$3"
}

crates="$(cd "$root/crates" && for d in */; do [ -f "$d/Cargo.toml" ] && echo "${d%/}"; done)"
check crates.md "crate" "$crates"

formats="$(variants "$root/crates/veripii-sources/src/container/mod.rs" Format)"
check containers.md "container format" "$formats"

units="$(variants "$root/crates/veripii-core/src/model.rs" ScanUnit)"
check scan-pipeline.md "scan unit kind" "$units"

main="$root/crates/veripii-cli/src/main.rs"
commands="$(variants "$main" Commands | kebab)"
check entry-points.md "command" "$commands"

targets="$(variants "$main" ScanTarget | kebab)"
check entry-points.md "scan subcommand" "$targets"

if [ "$missing" -ne 0 ]; then
    echo "Update docs/architecture/ (see docs/ARCHITECTURE.md, 'Keeping the diagrams current')." >&2
    exit 1
fi
echo "Architecture pages mention every crate, container format, scan unit kind and command."
