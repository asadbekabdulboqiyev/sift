#!/usr/bin/env bash
set -euo pipefail

# Sift verification demo launcher (local, authorized targets only).
# Starts a local demo target + dashboard and prints a clear verification checklist.
#
# Usage:
#   ./scripts/judge-demo.sh
#   LISTEN=0.0.0.0:18770 PUBLIC=1 ./scripts/judge-demo.sh
#
# Notes:
# - PUBLIC=1 binds dashboard to a non-loopback address and passes --dashboard-insecure.
#   Use only on a trusted local network.
# - Requires: go, curl.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_ADDR="${TARGET_ADDR:-127.0.0.1:18095}"
LISTEN="${LISTEN:-127.0.0.1:18770}"
PUBLIC="${PUBLIC:-0}"
DASHBOARD_BIN="${DASHBOARD_BIN:-$HOME/.local/bin/sift-dashboard}"

if ! command -v go >/dev/null 2>&1; then echo "go is required"; exit 1; fi
if ! command -v curl >/dev/null 2>&1; then echo "curl is required"; exit 1; fi
if [ ! -x "$DASHBOARD_BIN" ]; then
  echo "dashboard binary not found: $DASHBOARD_BIN"
  echo "Build it: go build -o ~/.local/bin/sift-dashboard ./cmd/sift-dashboard"
  exit 1
fi

mkdir -p /tmp/sift-verification-demo
TARGET_LOG="/tmp/sift-verification-demo/target.log"
DASH_LOG="/tmp/sift-verification-demo/dashboard.log"

cleanup() {
  echo ""
  echo "Stopping demo processes..."
  [ -n "${TARGET_PID:-}" ] && kill "$TARGET_PID" >/dev/null 2>&1 || true
  [ -n "${DASH_PID:-}" ] && kill "$DASH_PID" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "Starting demo target: http://${TARGET_ADDR}"
(
  cd "$ROOT"
  go run ./examples/perfect_demo_site -addr "$TARGET_ADDR" >"$TARGET_LOG" 2>&1
) &
TARGET_PID=$!

echo "Starting dashboard: http://${LISTEN}"
if [ "$PUBLIC" = "1" ]; then
  (
    cd "$ROOT"
    "$DASHBOARD_BIN" --listen "$LISTEN" --dashboard-insecure >"$DASH_LOG" 2>&1
  ) &
else
  (
    cd "$ROOT"
    "$DASHBOARD_BIN" --listen "$LISTEN" >"$DASH_LOG" 2>&1
  ) &
fi
DASH_PID=$!

sleep 2

for i in 1 2 3 4 5; do
  if curl -fsS "http://${TARGET_ADDR}/health" >/dev/null 2>&1; then break; fi
  sleep 1
done
for i in 1 2 3 4 5; do
  if curl -fsS "http://${LISTEN}/" >/dev/null 2>&1; then break; fi
  sleep 1
done

LAN_IP=""
if command -v ipconfig >/dev/null 2>&1; then
  LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || true)"
  [ -z "$LAN_IP" ] && LAN_IP="$(ipconfig getifaddr en1 2>/dev/null || true)"
fi

cat <<EOF

========================================================
 SIFT VERIFICATION DEMO READY
========================================================
Target:     http://${TARGET_ADDR}
Dashboard:  http://${LISTEN}
EOF

if [ -n "$LAN_IP" ]; then
  PORT="${LISTEN##*:}"
  echo "LAN URL:    http://${LAN_IP}:${PORT}  (use this for phone/same-network verification)"
fi

cat <<'EOF'

VERIFICATION FLOW (60-90 sec)
1) Open Dashboard -> Sift 360° -> target http://127.0.0.1:18095 -> Run 360° Audit.
2) Open "Open Verify Page" / scan QR -> status should be VERIFIED.
3) Click "Run Tamper Check" -> status should become NOT VERIFIED (Tampered).
4) Click "Restore Original" -> status should return to VERIFIED.
5) Download "Evidence Pack (.zip)".
6) Run CI gate:
   sift audit360 gate report.signed.json --min-score 80 --max-risk moderate

IMPORTANT
- For phone QR scanning, run with PUBLIC=1 and use the LAN URL on the same network.
- Use only local/authorized targets.
- Logs: /tmp/sift-verification-demo/target.log and /tmp/sift-verification-demo/dashboard.log

Press Ctrl+C to stop.
EOF

wait
