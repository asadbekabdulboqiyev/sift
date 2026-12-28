#!/usr/bin/env bash
# go-coverage-ratchet.sh - per-package Go coverage ratchet.
#
# Reads coverage-thresholds.json (package -> minimum statement coverage) and
# fails when a tracked package drops below its number. The point is not the
# percentage: it is that new code cannot land in a security-critical package
# without tests while nobody notices. When coverage improves, raise the
# threshold in the same change.
#
# Usage:
#   scripts/go-coverage-ratchet.sh                     # run the tests, then check
#   scripts/go-coverage-ratchet.sh --profile FILE      # check an existing profile
#   scripts/go-coverage-ratchet.sh --thresholds FILE   # other thresholds (self-test)
#
# Exit: 0 when every tracked package is at or above its threshold, 1 otherwise.

set -euo pipefail
cd "$(dirname "$0")/.."

thresholds=coverage-thresholds.json
profile=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      profile=${2:?--profile needs a file}
      shift 2
      ;;
    --thresholds)
      thresholds=${2:?--thresholds needs a file}
      shift 2
      ;;
    *)
      echo "usage: $0 [--profile FILE] [--thresholds FILE]" >&2
      exit 2
      ;;
  esac
done
[ -f "$thresholds" ] || {
  echo "go-coverage-ratchet: no thresholds file: $thresholds" >&2
  exit 2
}

work=$(mktemp -d "${TMPDIR:-/tmp}/go-cover.XXXXXX")
trap 'rm -rf "$work"' EXIT

if [ -z "$profile" ]; then
  profile=$work/coverage.out
  pkgs=$(jq -r 'keys[]' "$thresholds" | sed 's|^|./|')
  # shellcheck disable=SC2086
  go test -count=1 -covermode=atomic -coverprofile="$profile" $pkgs >/dev/null
fi
[ -s "$profile" ] || {
  echo "go-coverage-ratchet: empty coverage profile: $profile" >&2
  exit 2
}

mod=$(go list -m)
# One profile line is  file:startLine.startCol,endLine.endCol numStmt count
# (the first line is `mode: ...`). Sum statements per package and count a
# statement as covered when its execution count is non-zero.
awk -v mod="$mod" '
  /^mode:/ { next }
  {
    split($0, f, " ")
    file = f[1]
    sub(/:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+$/, "", file)
    pkg = file
    sub(/\/[^\/]+$/, "", pkg)
    if (index(pkg, mod "/") == 1) pkg = substr(pkg, length(mod) + 2)
    total[pkg] += f[2]
    if (f[3] + 0 > 0) covered[pkg] += f[2]
  }
  END { for (p in total) printf "%s %d %d\n", p, covered[p], total[p] }
' "$profile" | sort >"$work/measured.txt"

failed=0
seen=0
while IFS=' ' read -r pkg cov tot; do
  want=$(jq -r --arg p "$pkg" '.[$p] // empty' "$thresholds")
  [ -n "$want" ] || continue
  seen=$((seen + 1))
  pct=$(awk -v c="$cov" -v t="$tot" 'BEGIN { printf "%.2f", (t == 0 ? 0 : 100 * c / t) }')
  if awk -v got="$pct" -v w="$want" 'BEGIN { exit !(got + 0 >= w + 0) }'; then
    printf '  ok    %-34s %7s%% (>= %s)\n' "$pkg" "$pct" "$want"
  else
    printf '  FAIL  %-34s %7s%% (< %s)\n' "$pkg" "$pct" "$want"
    failed=$((failed + 1))
  fi
done <"$work/measured.txt"

tracked=$(jq 'length' "$thresholds")
if [ "$seen" -lt "$tracked" ]; then
  echo "  MISS  $((tracked - seen)) tracked package(s) absent from the profile"
  failed=$((failed + 1))
fi

if [ "$failed" -gt 0 ]; then
  echo "go-coverage-ratchet: FAILED - add tests for the new code, or lower a threshold only with a written reason."
  exit 1
fi
echo "go-coverage-ratchet: OK"
