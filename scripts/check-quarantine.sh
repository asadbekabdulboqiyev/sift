#!/usr/bin/env bash
# check-quarantine.sh - validates test-quarantine.txt (see docs/FLAKY-TESTS.md).
#
# Every entry must name an existing test, carry a future expiry no more than
# 30 days ahead, and that test must actually be skipped with the
# "quarantined:" marker. An empty list is valid.
set -euo pipefail

cd "$(dirname "$0")/.."

QUARANTINE_FILE=./test-quarantine.txt
if [ ! -f "$QUARANTINE_FILE" ]; then
  echo "check-quarantine: $QUARANTINE_FILE is missing" >&2
  exit 1
fi

line=0
entries=0
errors=0

fail() {
  echo "check-quarantine: line $1: $2" >&2
  errors=$((errors + 1))
}

require_field() {
  if [ -z "$2" ]; then
    fail "$line" "empty field '$1'"
  fi
}

while IFS='|' read -r pkg test owner expires issue reason extra; do
  line=$((line + 1))
  case "$pkg" in
    '' | '#'*) continue ;;
  esac
  entries=$((entries + 1))
  if [ -n "${extra:-}" ]; then
    fail "$line" "too many fields (a '|' inside a field?)"
    continue
  fi
  require_field pkg "$pkg"
  require_field test "$test"
  require_field owner "$owner"
  require_field expires "$expires"
  require_field issue "$issue"
  require_field reason "$reason"
  if ! grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' <<< "$expires"; then
    fail "$line" "expiry '$expires' is not YYYY-MM-DD"
    continue
  fi
  if ! python3 - "$expires" <<'PY'
import datetime
import sys

expires = datetime.date.fromisoformat(sys.argv[1])
today = datetime.date.today()
if expires < today:
    sys.exit("expired on %s" % expires.isoformat())
if (expires - today).days > 30:
    sys.exit("expiry %s is more than 30 days ahead" % expires.isoformat())
PY
  then
    fail "$line" "expiry $expires is expired or too far ahead"
  fi
  dir=$(go list -f '{{.Dir}}' "$pkg" 2>/dev/null) || dir=""
  if [ -z "$dir" ]; then
    fail "$line" "package '$pkg' does not resolve"
    continue
  fi
  if ! grep -rqs "func $test(" "$dir" --include='*_test.go'; then
    fail "$line" "test $test does not exist in $pkg"
    continue
  fi
  excerpt=$(grep -rs "func $test(" "$dir" --include='*_test.go' -A 15 || true)
  if ! grep -q 'quarantined:' <<< "$excerpt"; then
    fail "$line" "test $test has no t.Skip(\"quarantined: ...\") marker"
  fi
done < "$QUARANTINE_FILE"

if [ "$errors" -ne 0 ]; then
  echo "check-quarantine: $errors problem(s) in $entries entr(y/ies)" >&2
  exit 1
fi
echo "check-quarantine: OK - $entries entr(y/ies), none expired"
