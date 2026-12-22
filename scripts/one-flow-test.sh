#!/usr/bin/env bash
#
# one-flow-test.sh - the one-flow contract:
#   1. no pentest unless --pentest AND --authorized;
#   2. the final evidence is the load bundle and no certificate is issued;
#   3. the signing key is created once and verify is pinned to it;
#   4. the SLA verdict, p99 and error rate are printed, and a miss is never a pass.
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

fail() { echo "one-flow-test: FAIL - $*" >&2; exit 1; }

echo "== 1/2 happy path (the SLA holds) =="
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/ok" >"$WORK/ok.log" 2>&1 \
  || fail "the happy path exited non-zero: $(tail -n 3 "$WORK/ok.log")"
grep -q "^SLA: PASS$" "$WORK/ok.log" || fail "the happy path did not print SLA: PASS"
grep -q "p99:" "$WORK/ok.log" || fail "p99 is not printed"
grep -q "error rate:" "$WORK/ok.log" || fail "the error rate is not printed"

# 1. No pentest by default.
if [ -e "$WORK/ok/pentest" ]; then fail "the default flow ran a pentest"; fi
grep -q "skipped" "$WORK/ok.log" || fail "the default flow did not say the pentest is skipped"
RC=0
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --pentest --out "$WORK/need-auth" >"$WORK/need-auth.log" 2>&1 || RC=$?
[ "$RC" -eq 2 ] || fail "--pentest without --authorized must exit 2, got $RC"
grep -q "needs --authorized" "$WORK/need-auth.log" || fail "the missing authorization is not explained"

# 2. The bundle is the final evidence; no certificate is issued.
[ -f "$WORK/ok/flow-bundle.json" ] || fail "no bundle was sealed"
if [ -f "$WORK/ok/certificate.html" ]; then fail "a certificate was issued"; fi
if grep -qi "load.test certificate" "$WORK/ok.log"; then fail "the output calls it a load-test certificate"; fi
grep -q "evidence: $WORK/ok/flow-bundle.json" "$WORK/ok.log" || fail "the bundle is not named as the evidence"

# 3. The key is created once and the verify is pinned to it.
KEY_HASH="$(shasum -a 256 "$WORK/ok/flow.key" | awk '{print $1}')"
PUB="$(cat "$WORK/ok/flow.pub")"
grep -q -- "--expect-key $PUB" "$WORK/ok.log" || fail "the verify command is not pinned"
BUNDLE_KEY="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["signature"]["key"])' "$WORK/ok/flow-bundle.json")"
[ "$BUNDLE_KEY" = "$PUB" ] || fail "the bundle signature key is not the saved key"
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/ok" >"$WORK/ok2.log" 2>&1 \
  || fail "the second run exited non-zero"
[ "$(shasum -a 256 "$WORK/ok/flow.key" | awk '{print $1}')" = "$KEY_HASH" ] || fail "the signing key was rotated on the second run"
# A wrong pin must bite.
if ./bin/Sift verify --bundle "$WORK/ok/flow-bundle.json" --samples "$WORK/ok/flow-bundle.samples.jsonl" --allow-unpinned --expect-key "$(printf '0%.0s' $(seq 64))" >/dev/null 2>&1; then
  fail "a wrong --expect-key was accepted"
fi

echo "== 2/2 negative path (the p99 SLA is impossible) =="
RC=0
./scripts/one-flow.sh --url "$URL" --p99-ms 0.001 --error-pct 5 --duration 3 --out "$WORK/no" >"$WORK/no.log" 2>&1 || RC=$?
[ "$RC" -ne 0 ] || fail "the negative path exited 0"
grep -q "^SLA: FAIL$" "$WORK/no.log" || fail "the negative path did not print SLA: FAIL"
if grep -q "^SLA: PASS$" "$WORK/no.log"; then fail "the negative path claimed PASS"; fi

# --lang uz still prints the original Uzbek verdict.
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/uz" --lang uz >"$WORK/uz.log" 2>&1 \
  || fail "the --lang uz path exited non-zero"
grep -q "^SLA: HA$" "$WORK/uz.log" || fail "--lang uz did not print SLA: HA"

# SIFT_LANG=uz is the environment form of the same switch.
SIFT_LANG=uz ./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/env-uz" >"$WORK/env-uz.log" 2>&1 \
  || fail "the SIFT_LANG=uz path exited non-zero"
grep -q "^SLA: HA$" "$WORK/env-uz.log" || fail "SIFT_LANG=uz did not print SLA: HA"
grep -q "p99:" "$WORK/no.log" || fail "p99 is not printed on failure"
grep -q "error rate:" "$WORK/no.log" || fail "the error rate is not printed on failure"

# A stale bundle from a previous run must not be reused when the new run
# cannot seal one (unreachable target).
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/stale" >/dev/null 2>&1 \
  || fail "the stale setup run failed"
OLD_BUNDLE="$(shasum -a 256 "$WORK/stale/flow-bundle.json" | awk '{print $1}')"
RC=0
./scripts/one-flow.sh --url http://127.0.0.1:1/health --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/stale" >"$WORK/stale.log" 2>&1 || RC=$?
[ "$RC" -ne 0 ] || fail "an unreachable target exited 0"
if [ -f "$WORK/stale/flow-bundle.json" ]; then
  NEW_BUNDLE="$(shasum -a 256 "$WORK/stale/flow-bundle.json" | awk '{print $1}')"
  [ "$NEW_BUNDLE" != "$OLD_BUNDLE" ] || fail "the previous run's bundle was reused"
fi
if grep -q "^SLA: PASS$" "$WORK/stale.log"; then fail "an unreachable target claimed PASS"; fi

echo "== --pentest with --authorized runs the assessment =="
export SIFT_HOME="$WORK/home"
mkdir -p "$SIFT_HOME"
./bin/Sift authorize add --pattern 127.0.0.1 --approver test --ticket T-1 >/dev/null
./scripts/one-flow.sh --url "$URL" --p99-ms 2000 --error-pct 5 --duration 3 --out "$WORK/pen" \
  --pentest --authorized T-1 >"$WORK/pen.log" 2>&1 || fail "the --pentest run failed"
[ -d "$WORK/pen/pentest" ] || fail "--pentest did not run the pentest"
grep -q "pentest exit:" "$WORK/pen.log" || fail "the pentest result is not reported"
grep -q "^SLA: PASS$" "$WORK/pen.log" || fail "the SLA verdict is missing in the pentest run"
unset SIFT_HOME

echo "one-flow-test: OK"
