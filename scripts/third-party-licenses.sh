#!/usr/bin/env bash
# Writes THIRD-PARTY-LICENSES.txt: the licences of the crates built into the
# veripii and veripii-net binaries (about.toml, about.hbs). Needs cargo-about,
# named by CARGO_ABOUT or found on PATH. release.yml runs it for every release
# and puts the file in each archive; it is not kept in the repository, as
# Cargo.lock changes every week.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-${ROOT}/THIRD-PARTY-LICENSES.txt}"
ABOUT="${CARGO_ABOUT:-cargo-about}"

if ! command -v "${ABOUT}" >/dev/null 2>&1; then
  echo "cargo-about not found; install it or set CARGO_ABOUT" >&2
  exit 2
fi

cd "${ROOT}"
"${ABOUT}" generate --locked --fail --all-features --workspace about.hbs -o "${OUT}"

# Both builds must be covered: a crate of each, and the licence texts.
for needle in "mail-parser " "hayro-interpret " "ureq " "Apache License" "MIT License"; do
  if ! grep -q "${needle}" "${OUT}"; then
    echo "${OUT} does not mention '${needle}'" >&2
    exit 2
  fi
done
echo "Wrote ${OUT}"
