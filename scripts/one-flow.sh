#!/usr/bin/env bash
#
# one-flow.sh - one command for a gated load test whose final evidence is the
# sealed vpmp bundle.
#
# It calls the existing Sift functions in order, never reimplementing them:
#
#   1. keygen     once: the signing key is created and kept in $OUT
#   2. run        the load test with the SLA enforced (--expect-p99-ms,
#                 --expect-error-rate), sealing a bundle
#   3. verify     the evidence gate, pinned to that key (--expect-key)
#   4. pentest    only with --pentest AND --authorized: an extra signal
#
# No certificate is issued. ss-cert cannot bind a load-test bundle, so a
# certificate here would be a pentest certificate wearing a load-test name.
#
# It ends with the SLA verdict (PASS / FAIL; HA / YO'Q with --lang uz), the
# measured p99 and error rate, the bundle and the exact verify command.
#
# Usage:
#   ./scripts/one-flow.sh --url http://127.0.0.1:8090/health \
#       --p99-ms 2000 --error-pct 5
#   ./scripts/one-flow.sh --url ... --p99-ms 2000 --error-pct 5 \
#       --pentest --authorized <ticket>
#   ./scripts/one-flow.sh --url ... --p99-ms 2000 --error-pct 5 --lang uz
#
# Language: English by default; --lang uz or SIFT_LANG=uz prints the verdict
# as HA / YO'Q.
#
# Requires: go (to build if ./bin/Sift is absent), python3 (JSON report).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

URL=""
P99=""
ERR=""
DURATION=10
RPS=200
USERS=20
DEPTH=1
AUTH=""
PENTEST=0
OUT="./one-flow-out"
LANG_OPT="${SIFT_LANG:-en}"

while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="${2:-}"; shift 2 ;;
    --p99-ms) P99="${2:-}"; shift 2 ;;
    --error-pct) ERR="${2:-}"; shift 2 ;;
    --duration) DURATION="${2:-}"; shift 2 ;;
    --rps) RPS="${2:-}"; shift 2 ;;
    --users) USERS="${2:-}"; shift 2 ;;
    --depth) DEPTH="${2:-}"; shift 2 ;;
    --authorized) AUTH="${2:-}"; shift 2 ;;
    --pentest) PENTEST=1; shift ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --lang) LANG_OPT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "one-flow: unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$URL" ] || [ -z "$P99" ] || [ -z "$ERR" ]; then
  echo "one-flow: --url, --p99-ms and --error-pct are required" >&2
  exit 2
fi
if [ "$PENTEST" -eq 1 ] && [ -z "$AUTH" ]; then
  echo "one-flow: --pentest needs --authorized <ticket> (Sift authorize add ...)" >&2
  exit 2
fi

HOST="$(python3 -c 'import sys,urllib.parse as u; print(u.urlparse(sys.argv[1]).hostname or "")' "$URL")"
if [ -z "$HOST" ]; then
  echo "one-flow: cannot read a host from $URL" >&2
  exit 2
fi

BIN="${SIFT_BIN:-$ROOT/bin/Sift}"
mkdir -p "$OUT"
if [ ! -x "$BIN" ]; then
  BIN="$OUT/Sift"
  go build -o "$BIN" ./cmd/sift
fi

# A previous run's artifacts must never be mistaken for this run's result.
rm -f "$OUT/flow-bundle.json" "$OUT/flow-bundle.samples.jsonl"

step() { printf '\n== %s ==\n' "$*"; }

step "1/4 key and SLA-enforced run (p99 <= ${P99} ms, errors <= ${ERR}%)"
# The key is created once and kept: the same identity across runs in $OUT.
if [ ! -f "$OUT/flow.key" ] || [ ! -f "$OUT/flow.pub" ]; then
  "$BIN" keygen --out "$OUT/flow.key" --force 2>/dev/null | sed -n 's/^public key: //p' >"$OUT/flow.pub"
  echo "signing key created: $OUT/flow.key"
fi
PUB="$(cat "$OUT/flow.pub")"
[ -n "$PUB" ] || { echo "one-flow: $OUT/flow.pub is empty; remove $OUT/flow.key and re-run" >&2; exit 2; }

RUN_RC=0
"$BIN" run --url "$URL" --duration "$DURATION" --rps "$RPS" --users "$USERS" \
  --allow-private \
  --expect-p99-ms "$P99" --expect-error-rate "$ERR" \
  --emit-bundle "$OUT/flow-bundle.json" --bundle-key "$OUT/flow.key" \
  --report-dir "$OUT/reports" >"$OUT/run.log" 2>&1 || RUN_RC=$?
echo "run exit: $RUN_RC (0 = the SLA held)"

step "2/4 evidence gate (the sealed bundle, pinned to $PUB)"
VERIFY_RC=0
VERIFY_CMD="$BIN verify --bundle $OUT/flow-bundle.json --samples $OUT/flow-bundle.samples.jsonl --allow-unpinned --expect-key $PUB"
if [ -f "$OUT/flow-bundle.json" ] && [ -f "$OUT/flow-bundle.samples.jsonl" ]; then
  $VERIFY_CMD >"$OUT/verify.log" 2>&1 || VERIFY_RC=$?
else
  VERIFY_RC=1
  echo "no bundle was sealed" >"$OUT/verify.log"
fi
echo "verify exit: $VERIFY_RC (0 = intact and signed by the pinned key)"

step "3/4 measured result"
P99_MS="?"
ERR_PCT="?"
REPORT="$(ls -t "$OUT"/reports/*.json 2>/dev/null | head -n 1 || true)"
if [ -n "$REPORT" ]; then
  read -r P99_NS ERR_PCT < <(python3 - "$REPORT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
p99 = (d.get("overall") or {}).get("p99", 0)
print(int(p99), d.get("error_rate_pct", 0))
PY
)
  P99_MS="$(python3 -c "print(f'{$P99_NS/1e6:.3f}')")"
fi
echo "p99: ${P99_MS} ms (SLA <= ${P99} ms) · error rate: ${ERR_PCT}% (SLA <= ${ERR}%)"

step "4/4 optional security assessment"
if [ "$PENTEST" -eq 1 ]; then
  PENTEST_RC=0
  "$BIN" pentest --target "$URL" --depth "$DEPTH" --format json --output "$OUT/pentest" \
    --allow "$HOST" --authorized "$AUTH" >"$OUT/pentest.log" 2>&1 || PENTEST_RC=$?
  PENTEST_JSON="$(ls -t "$OUT"/pentest/*.json 2>/dev/null | head -n 1 || true)"
  echo "pentest exit: $PENTEST_RC · report: ${PENTEST_JSON:-none}"
  echo "note: the pentest is an extra signal; it is not bound to the load bundle"
else
  echo "skipped (pass --pentest --authorized <ticket> to run it)"
fi

echo
SLA_OK=0
if [ "$RUN_RC" -eq 0 ] && [ "$VERIFY_RC" -eq 0 ]; then SLA_OK=1; fi
if [ "$SLA_OK" -eq 1 ]; then
  if [ "$LANG_OPT" = "uz" ]; then echo "SLA: HA"; else echo "SLA: PASS"; fi
else
  if [ "$LANG_OPT" = "uz" ]; then echo "SLA: YO'Q"; else echo "SLA: FAIL"; fi
fi
echo "  p99: ${P99_MS} ms (SLA <= ${P99} ms)"
echo "  error rate: ${ERR_PCT}% (SLA <= ${ERR}%)"
echo "  evidence: $OUT/flow-bundle.json ($([ "$VERIFY_RC" -eq 0 ] && echo 'verified' || echo 'NOT verified'), pinned to $PUB)"
echo "  verify with: $VERIFY_CMD"
echo "  note: no certificate is issued: ss-cert cannot bind this load bundle"
[ "$SLA_OK" -eq 1 ] || exit 1
