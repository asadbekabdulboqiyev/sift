#!/usr/bin/env bash
#
# reproducible-build.sh — prove the Trust Portal build is deterministic:
# two builds of the same inputs must produce byte-identical output.
#
# Usage: bash scripts/reproducible-build.sh
# Exit:  0 when both builds hash the same, 1 otherwise.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

out=docs/verify/index.html
node web/trust-portal/build.mjs >/dev/null
first=$(shasum -a 256 "$out" | awk '{print $1}')
node web/trust-portal/build.mjs >/dev/null
second=$(shasum -a 256 "$out" | awk '{print $1}')

if [[ "$first" == "$second" ]]; then
  echo "reproducible-build: OK — two builds hash to $first"
  exit 0
fi
echo "reproducible-build: FAILED — $first != $second" >&2
exit 1
