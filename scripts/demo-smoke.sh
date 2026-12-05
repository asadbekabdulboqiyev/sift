#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== Sift demo smoke check =="

echo "[1/5] Go tests (urlcheck)"
GOCACHE=/tmp/gocache18 go test ./internal/urlcheck -count=1

echo "[2/5] Vet (core packages)"
GOCACHE=/tmp/gocache18 go vet ./internal/urlcheck ./internal/dashboard/... ./cmd/sift/...

echo "[3/5] Build binaries"
GOCACHE=/tmp/gocache18 go build -o /tmp/sift-smoke ./cmd/sift
GOCACHE=/tmp/gocache18 go build -o /tmp/sift-dashboard-smoke ./cmd/sift-dashboard

echo "[4/5] URL safety check (suspicious link)"
set +e
RISKY_OUT=$(/tmp/sift-smoke urlcheck 'http://accounts-google.com.verify-login.xyz/signin' --json 2>/dev/null)
RISKY_CODE=$?
set -e
echo "$RISKY_OUT" | grep -q '"verdict": "RISKY"'
if [ "$RISKY_CODE" -ne 1 ]; then echo "Expected exit code 1 for RISKY"; exit 1; fi

echo "[5/6] URL safety check (normal link parse)"
set +e
SAFE_OUT=$(/tmp/sift-smoke urlcheck 'https://github.com' --json 2>/dev/null)
SAFE_CODE=$?
set -e
echo "$SAFE_OUT" | grep -q '"verdict"'
if [ "$SAFE_CODE" -ne 0 ]; then echo "Expected exit code 0 for normal URL"; exit 1; fi

echo "[6/7] CLI command surface"
HELP_OUT=$(/tmp/sift-smoke --help 2>&1 || true)
echo "$HELP_OUT" | grep -q "urlcheck"
A360_HELP=$(/tmp/sift-smoke audit360 --help 2>&1 || true)
echo "$A360_HELP" | grep -q "verify"

echo "[7/7] Dashboard API smoke (url check + system check)"
/tmp/sift-dashboard-smoke -listen 127.0.0.1:18775 >/tmp/sift_dash_smoke_api.log 2>&1 &
DASH_PID=$!
sleep 1
URL_JSON=$(curl -s -X POST http://127.0.0.1:18775/api/insights/url-check -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:18775' -d '{"url":"http://accounts-google.com.verify-login.xyz/signin"}')
SYS_JSON=$(curl -s -X POST http://127.0.0.1:18775/api/insights/system-check -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:18775' -d '{}')
VERIFY_HTML=$(curl -s http://127.0.0.1:18775/verify)
kill "$DASH_PID" 2>/dev/null || true
echo "$URL_JSON" | grep -q '"verdict"'
echo "$SYS_JSON" | grep -q '"ready"'
echo "$VERIFY_HTML" | grep -q "Verify Report"

echo "PASS: demo smoke check completed"
