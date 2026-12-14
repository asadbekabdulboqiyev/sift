#!/usr/bin/env bash
#
# one-flow.sh - one command for a gated, sealed assessment of a URL.
#
# It calls the existing Sift functions in order, never reimplementing them:
#
#   1. run        the load test, with the SLA enforced (--expect-p99-ms,
#                 --expect-error-rate), sealing a vpmp bundle
#   2. verify     the evidence gate: the bundle must verify offline
#   3. pentest    a depth-limited security assessment of the same URL
#   4. certificate  seal the pentest report as an ss-cert/v5 certificate
#   5. certificate <html>  verify the certificate copy
#
# The SLA gate is a hard stop: when the run misses it (or the evidence does
# not verify) the script prints RESULT: NO and issues no certificate.
#
# Usage:
#   ./scripts/one-flow.sh --url http://127.0.0.1:8090/health \
#       --p99-ms 2000 --error-pct 5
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
OUT="./one-flow-out"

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
    --out) OUT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "one-flow: unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$URL" ] || [ -z "$P99" ] || [ -z "$ERR" ]; then
  echo "one-flow: --url, --p99-ms and --error-pct are required" >&2
  exit 2
fi

HOST="$(python3 -c 'import sys,urllib.parse as u; h=u.urlparse(sys.argv[1]).hostname or ""; print(h)' "$URL")"
if [ -z "$HOST" ]; then
  echo "one-flow: cannot read a host from $URL" >&2
  exit 2
fi

BIN="${SIFT_BIN:-$ROOT/bin/Sift}"
if [ ! -x "$BIN" ]; then
  BIN="$OUT/Sift"
  mkdir -p "$OUT"
  go build -o "$BIN" ./cmd/sift
fi
mkdir -p "$OUT"
# A previous run's artifacts must never be mistaken for this run's result.
rm -f "$OUT/certificate.html" "$OUT/certificate.json" "$OUT/certificate.pdf" \
  "$OUT/flow-bundle.json" "$OUT/flow-bundle.samples.jsonl"

step() { printf '\n== %s ==\n' "$*"; }

step "1/5 run with the SLA gate (p99 <= ${P99} ms, errors <= ${ERR}%)"
"$BIN" keygen --out "$OUT/flow.key" --force >/dev/null 2>&1
RUN_RC=0
"$BIN" run --url "$URL" --duration "$DURATION" --rps "$RPS" --users "$USERS" \
  --allow-private \
  --expect-p99-ms "$P99" --expect-error-rate "$ERR" \
  --emit-bundle "$OUT/flow-bundle.json" --bundle-key "$OUT/flow.key" \
  --report-dir "$OUT/reports" >"$OUT/run.log" 2>&1 || RUN_RC=$?
echo "run exit: $RUN_RC (0 = the SLA held)"

step "2/5 evidence gate (the sealed bundle must verify)"
VERIFY_RC=0
if [ -f "$OUT/flow-bundle.json" ] && [ -f "$OUT/flow-bundle.samples.jsonl" ]; then
  "$BIN" verify --bundle "$OUT/flow-bundle.json" --samples "$OUT/flow-bundle.samples.jsonl" --allow-unpinned >"$OUT/verify.log" 2>&1 || VERIFY_RC=$?
else
  VERIFY_RC=1
  echo "no bundle was sealed" >"$OUT/verify.log"
fi
echo "verify exit: $VERIFY_RC (0 = the evidence is intact)"

if [ "$RUN_RC" -ne 0 ] || [ "$VERIFY_RC" -ne 0 ]; then
  echo
  echo "RESULT: NO"
  if [ "$RUN_RC" -ne 0 ]; then
    echo "  reason: the SLA was missed or the run failed (see $OUT/run.log)"
  else
    echo "  reason: the evidence did not verify (see $OUT/verify.log)"
  fi
  exit 1
fi

step "3/5 security assessment of $HOST (depth $DEPTH)"
PENTEST_ARGS=(--target "$URL" --depth "$DEPTH" --format json --output "$OUT/pentest" --allow "$HOST")
if [ -n "$AUTH" ]; then
  PENTEST_ARGS+=(--authorized "$AUTH")
fi
PENTEST_RC=0
# A pentest with findings exits non-zero (like the run): the report is the
# product, so keep it and let the certificate step decide.
"$BIN" pentest "${PENTEST_ARGS[@]}" >"$OUT/pentest.log" 2>&1 || PENTEST_RC=$?
echo "pentest exit: $PENTEST_RC (findings are reported in the certificate)"
PENTEST_JSON="$(ls -t "$OUT"/pentest/*.json 2>/dev/null | head -n 1 || true)"
if [ -z "$PENTEST_JSON" ]; then
  echo
  echo "RESULT: NO"
  echo "  reason: the pentest produced no JSON report (see $OUT/pentest.log)"
  exit 1
fi

step "4/5 issue the certificate"
"$BIN" certificate "$PENTEST_JSON" --v5 --out "$OUT/certificate" >"$OUT/cert-issue.log" 2>&1
CERT_HTML="$OUT/certificate.html"

step "5/5 verify the certificate"
CERT_VERIFY_CMD="$BIN certificate $CERT_HTML --allow-unpinned"
CERT_RC=0
$CERT_VERIFY_CMD >"$OUT/cert-verify.log" 2>&1 || CERT_RC=$?

echo
if [ "$CERT_RC" -eq 0 ]; then
  echo "RESULT: YES"
  echo "certificate: $CERT_HTML"
  echo "verify with: $CERT_VERIFY_CMD"
else
  echo "RESULT: NO"
  echo "  reason: the certificate did not verify (see $OUT/cert-verify.log)"
  exit 1
fi
