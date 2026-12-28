#!/usr/bin/env bash
#
# verify-scale.sh — measure the JavaScript verifier on real, signed bundles.
#
# The verifier must stay usable at industrial evidence sizes, not only on the
# ten-record fixtures in the unit tests. This script builds deterministic
# bundles with web/verifier/gen-scale.go (fixed keys and records, signed by the
# package's own producer), verifies them through verify-cli.mjs and prints the
# wall time for each size. The last case corrupts one worker's Merkle root,
# which forces the verifier to sweep every leaf's audit path: it is the case
# that used to be quadratic and is now O(n log n).
#
# Usage:  bash scripts/verify-scale.sh [records...]
#         (default sizes: 1000 10000 100000)
# Exit:   0 when every case produced a report, 1 otherwise.

set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root" || exit 1

command -v node >/dev/null 2>&1 || { echo "verify-scale: node is required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "verify-scale: go is required (to build the signed fixtures)" >&2; exit 1; }

sizes=("$@")
if [[ ${#sizes[@]} -eq 0 ]]; then
  sizes=(1000 10000 100000)
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/sift-scale.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT

TIMEFORMAT='  real %3R s'

failed=0
for n in "${sizes[@]}"; do
  echo "── ${n} records, genuine bundle"
  if ! go run web/verifier/gen-scale.go "$n" "$work/b$n" >/dev/null; then
    echo "verify-scale: could not generate the ${n}-record fixture" >&2
    failed=1
    continue
  fi
  time node web/verifier/verify-cli.mjs \
    --bundle "$work/b$n.json" --samples "$work/b$n.samples.jsonl" >"$work/out.txt" 2>&1
  rc=$?
  head -n 4 "$work/out.txt" | sed 's/^/  /'
  [[ $rc -eq 0 ]] || failed=1
done

big=${sizes[${#sizes[@]}-1]}
echo "── ${big} records, one corrupted worker root (forces the every-leaf sweep)"
if python3 - "$work/b$big.json" "$work/b$big-bad.json" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
b = json.load(open(src))
root = b["workers"][0]["commit"]["merkle_root"]
b["workers"][0]["commit"]["merkle_root"] = ("0" if root[0] != "0" else "1") + root[1:]
json.dump(b, open(dst, "w"), separators=(",", ":"))
PY
then
  time node web/verifier/verify-cli.mjs \
    --bundle "$work/b$big-bad.json" --samples "$work/b$big.samples.jsonl" >"$work/bad.txt" 2>&1
  rc=$?
  # A corrupted root must FAIL (exit 1), not pass and not crash (exit 2+).
  if [[ $rc -eq 1 ]] && grep -q 'commit-root' "$work/bad.txt"; then
    echo "  refused as expected (commit-root)"
    grep -m1 'commit-root' "$work/bad.txt" | cut -c1-150 | sed 's/^/  /'
  else
    echo "verify-scale: the corrupted root was not refused with a commit-root error (exit $rc)" >&2
    failed=1
  fi
else
  echo "verify-scale: python3 is required for the corrupted-root case" >&2
  failed=1
fi

exit $failed
