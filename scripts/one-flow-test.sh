#!/usr/bin/env bash
#
# one-flow-test.sh - the one-flow SLA gate must never report a miss as a pass.
#
# Starts the bundled demo target, runs the happy path (SLA held) and the
# negative path (p99 SLA impossible), and asserts:
#   - the happy path prints RESULT: YES and leaves a certificate;
#   - the negative path prints RESULT: NO, prints no YES, and leaves none.
#
# Usage: ./scripts/one-flow-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/one-flow-test.XXXXXX")"
TARGET_PID=""
cleanup() {
  [ -n "$TARGET_PID" ] && kill "$TARGET_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
go build -o "$WORK/demo_server" examples/demo_server.go
"$WORK/demo_server" "127.0.0.1:$PORT" >"$WORK/target.log" 2>&1 &
TARGET_PID=$!
for _ in $(seq 1 50); do
  if curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/health" 2>/dev/null; then break; fi
  sleep 0.1
done
URL="http://127.0.0.1:${PORT}/health"

export SIFT_HOME="$WORK/home"
mkdir -p "$SIFT_HOME"
./bin/Sift authorize add --pattern 127.0.0.1 --approver test --ticket T-1 >/dev/null

fail() { echo "one-flow-test: FAIL - $*" >&2; exit 1; }

echo "== happy path (the SLA holds) =="
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 \
  --out "$WORK/ok" --authorized T-1 >"$WORK/ok.log" 2>&1 \
  || fail "the happy path exited non-zero: $(tail -n 3 "$WORK/ok.log")"
grep -q "RESULT: YES" "$WORK/ok.log" || fail "the happy path did not print YES"
[ -f "$WORK/ok/certificate.html" ] || fail "the happy path left no certificate"

echo "== negative path into the same directory (stale artifacts) =="
RC=0
./scripts/one-flow.sh --url "$URL" --p99-ms 0.001 --error-pct 5 --duration 3 \
  --out "$WORK/ok" --authorized T-1 >"$WORK/stale.log" 2>&1 || RC=$?
[ "$RC" -ne 0 ] || fail "the stale negative path exited 0"
grep -q "RESULT: NO" "$WORK/stale.log" || fail "the stale negative path did not print NO"
if [ -f "$WORK/ok/certificate.html" ]; then fail "a previous run's certificate survived a NO result"; fi

echo "== negative path (the p99 SLA is impossible) =="
RC=0
./scripts/one-flow.sh --url "$URL" --p99-ms 0.001 --error-pct 5 --duration 3 \
  --out "$WORK/no" --authorized T-1 >"$WORK/no.log" 2>&1 || RC=$?
[ "$RC" -ne 0 ] || fail "the negative path exited 0"
grep -q "RESULT: NO" "$WORK/no.log" || fail "the negative path did not print NO"
if grep -q "RESULT: YES" "$WORK/no.log"; then fail "the negative path claimed YES"; fi
if [ -f "$WORK/no/certificate.html" ]; then fail "the negative path issued a certificate"; fi

echo "one-flow-test: OK"
