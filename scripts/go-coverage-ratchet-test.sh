#!/usr/bin/env bash
# go-coverage-ratchet-test.sh - self-test for go-coverage-ratchet.sh.
# Synthetic profiles only: no test suite runs, so it is fast and deterministic.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d "${TMPDIR:-/tmp}/go-cover-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
mod=$(go list -m)

# One package at exactly 50%: ten covered statements, ten uncovered.
cat >"$work/cov.out" <<EOF
mode: atomic
$mod/a/b/f.go:1.1,1.2 10 1
$mod/a/b/g.go:1.1,1.2 10 0
EOF

printf '{"a/b": 50}\n' >"$work/pass.json"
printf '{"a/b": 50.01}\n' >"$work/fail.json"
printf '{"a/b": 50, "a/absent": 1}\n' >"$work/miss.json"

bash scripts/go-coverage-ratchet.sh --profile "$work/cov.out" --thresholds "$work/pass.json" >/dev/null
echo "ok   a package at its threshold passes"

if bash scripts/go-coverage-ratchet.sh --profile "$work/cov.out" --thresholds "$work/fail.json" >/dev/null 2>&1; then
  echo "FAIL a drop below the threshold passed" >&2
  exit 1
fi
echo "ok   a drop fails"

if bash scripts/go-coverage-ratchet.sh --profile "$work/cov.out" --thresholds "$work/miss.json" >/dev/null 2>&1; then
  echo "FAIL a tracked package absent from the profile passed" >&2
  exit 1
fi
echo "ok   a missing package fails"
