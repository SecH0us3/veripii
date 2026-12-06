#!/usr/bin/env bash
# Fails when the default `veripii` build depends on network code. Registry
# downloads live in crates/veripii-net, linked only with `--features net`.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

network='^(veripii-net|ureq|ureq-proto|rustls|rustls-webpki|webpki-roots|ring|hyper|reqwest|native-tls|openssl|curl) '

default="$(cargo tree --locked -p veripii-cli -e normal,build --prefix none --format '{p}')"
if found="$(grep -E "${network}" <<<"${default}")"; then
  echo "The default veripii build must not depend on network crates:" >&2
  sort -u <<<"${found}" >&2
  exit 1
fi

# The check itself must see the crates when they are there.
net="$(cargo tree --locked -p veripii-cli -e normal,build --features net --prefix none --format '{p}')"
if ! grep -qE '^veripii-net ' <<<"${net}"; then
  echo "check-no-network: veripii-net is missing from the net build; update this script" >&2
  exit 2
fi
echo "The default veripii build has no network crates."
