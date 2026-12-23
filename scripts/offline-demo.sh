#!/usr/bin/env bash
# offline-demo.sh - one self-contained, 100% offline demo of the
# v2.3.0-sovereign-shield stack. No third-party network access is required: every
# binary is built from this checkout and every service is local.
#
# It shows, in order:
#   1. sift doctor        host pre-flight (limits, keys, clock, services)
#   2. adversary          sift simulate-attack, a sealed MITRE ATT&CK report
#   3. ss-cert/v6         sift certificate: A4 PDF + JSON + W3C VC + X.509,
#                         plus a tampered copy the verifier refuses
#   4. evidence            load-test bundle: seal -> verify -> one-byte edit
#
# Usage:
#   ./scripts/offline-demo.sh          (or: make demo-industrial)
#
# Generated artefacts land in ./demo-artifacts/ (gitignored).
# Requires: go, bash, curl, python3. Exits non-zero if a step fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sift-offline-demo.XXXXXX")"
ARTIFACTS="$ROOT/demo-artifacts"
CLEANUP_PIDS=()
cleanup() {
  for pid in "${CLEANUP_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n\033[1m── %s ──\033[0m\n' "$1"; }
# The private SIFT_HOME keeps the demo hermetic: it never reads or writes the
# operator's real keys, trust store or authorization policy.
export SIFT_HOME="$WORK/home"

say "build"
GOCACHE="${GOCACHE:-/tmp/gocache-offline-demo}" go build -o "$WORK/sift" ./cmd/sift
GOCACHE="${GOCACHE:-/tmp/gocache-offline-demo}" go build -o "$WORK/demo_server" ./examples/demo_server.go
echo "built sift + demo_server"

# Pick a free loopback port so the demo never collides with a running service.
PORT="$(python3 -c 'import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TARGET="127.0.0.1:$PORT"
BASE="http://$TARGET"

say "1/4  sift doctor (host pre-flight)"
if "$WORK/sift" doctor; then
  echo "host readiness: no failing checks"
else
  echo "doctor reported failing checks; continuing - the demo itself needs none of them"
fi

say "start local target on $TARGET"
"$WORK/demo_server" "$TARGET" >"$WORK/target.log" 2>&1 &
CLEANUP_PIDS+=("$!")
for _ in $(seq 1 50); do
  if curl -fsS -o /dev/null "$BASE/health" 2>/dev/null; then break; fi
  sleep 0.1
done
curl -fsS -o /dev/null "$BASE/health" || { echo "target did not start"; cat "$WORK/target.log"; exit 1; }
echo "target is healthy: $BASE/health"

say "2/4  adversary emulation (sealed MITRE ATT&CK report)"
"$WORK/sift" authorize add --pattern 127.0.0.1 --approver demo --ticket DEMO-1 >/dev/null
"$WORK/sift" simulate-attack --target "$BASE" --authorized DEMO-1 \
  --out "$WORK/adversary.json" --html "$WORK/adversary.html" | tail -n 4

say "3/4  institutional certificate bundle (ss-cert/v6)"
# The adversary report has its own sealed schema; ss-cert binds pentest or
# templates assessments, so the certificate is issued from a pentest report
# against the same local target. Exit 2 is the documented "high findings"
# verdict, not a crash: the report file is what matters.
rm -rf "$WORK/pentest-out"
"$WORK/sift" pentest --target "$BASE" --authorized DEMO-1 \
  --format json --output "$WORK/pentest-out" >"$WORK/pentest.log" 2>&1 || true
if [ ! -f "$WORK/pentest-out/pentest.json" ]; then
  echo "pentest did not produce a report"; tail -n 20 "$WORK/pentest.log"; exit 1
fi
"$WORK/sift" certificate "$WORK/pentest-out/pentest.json" --v6 --out "$WORK/cert" >"$WORK/cert.log" 2>&1
grep -E "version|signer|files" -A4 "$WORK/cert.log" | head -n 10 || true

rm -rf "$ARTIFACTS"
mkdir -p "$ARTIFACTS"
cp "$WORK/cert.json" "$ARTIFACTS/cert.json"
cp "$WORK/cert.html" "$ARTIFACTS/cert.html"
cp "$WORK/cert.pdf" "$ARTIFACTS/cert.pdf"          # A4, PKCS#7-signed
cp "$WORK/adversary.json" "$ARTIFACTS/adversary-report.json"
cp "$WORK/adversary.html" "$ARTIFACTS/adversary-report.html"
cp "$WORK/pentest-out/pentest.json" "$ARTIFACTS/pentest-report.json"

"$WORK/sift" certificate export "$WORK/cert.json" --format w3c-vc \
  --out "$ARTIFACTS/cert-vc.json" >/dev/null
"$WORK/sift" certificate export "$WORK/cert.json" --format x509-pem \
  --out "$ARTIFACTS/cert-x509.pem" >/dev/null
echo "exported: cert.pdf, cert.json, cert.html, cert-vc.json (W3C VC 2.0), cert-x509.pem"

# Tampered copy: one signed field changed, signature left intact.
python3 - "$WORK/cert.json" "$ARTIFACTS/cert-tampered.json" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))
before = d["assessment"]["risk_score"]
d["assessment"]["risk_score"] = before + 10
json.dump(d, open(dst, "w"), indent=2)
print(f"tampered copy: assessment.risk_score {before} -> {d['assessment']['risk_score']}")
PY

echo
echo "  verify the genuine certificate:"
"$WORK/sift" certificate "$ARTIFACTS/cert.json" --allow-unpinned 2>&1 | grep -E "VALID|VERIFIED|INVALID" | head -n 1
echo "  verify the tampered copy (must be refused):"
set +e
TAMPER_OUT="$("$WORK/sift" certificate "$ARTIFACTS/cert-tampered.json" --allow-unpinned 2>&1)"
TAMPER_CODE=$?
set -e
printf '%s\n' "$TAMPER_OUT" | grep -E "VALID|VERIFIED|INVALID" | head -n 1
if [ "$TAMPER_CODE" -eq 0 ]; then
  echo "the verifier accepted a tampered certificate"; exit 1
fi

say "4/4  verifiable measurement (seal, verify, tamper, restore)"
# The target announces its witness key at startup. That line is the only
# out-of-band source a pin may come from - never the bundle being checked.
TARGET_WITNESS_KEY="$(sed -n 's/^.*target witness key: \([0-9a-f]*\).*/\1/p' "$WORK/target.log" | head -n 1)"
DEMO_URL="$BASE/health" SIFT_TARGET_KEY="$TARGET_WITNESS_KEY" SIFT_BIN="$WORK/sift" bash scripts/demo-verified.sh

say "done"
echo "Artefacts in ./demo-artifacts/ (gitignored):"
printf '  %s\n' "$ARTIFACTS"/*
echo
echo "You saw: a host pre-flight, a sealed adversary report, an ss-cert/v6"
echo "certificate in four formats that a third party can verify offline, a"
echo "tampered copy the verifier refuses, and a load-test bundle any third"
echo "party can re-check. All of it ran on this machine, offline."
