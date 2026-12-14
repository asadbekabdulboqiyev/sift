#!/usr/bin/env bash
# olympiad-demo.sh — one self-contained, offline demo for the "Ixtirochilikka
# qadam" olympiad. It starts its own local target, shows verifiable measurement
# (seal -> verify -> tamper -> detect -> restore) and the URL-safety check, then
# cleans up. No network access to third parties is required.
#
# Usage:
#   ./scripts/olympiad-demo.sh
#
# Requires: go, bash. Exits non-zero if any step fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sift-olympiad.XXXXXX")"
CLEANUP_PIDS=()
cleanup() {
  for pid in "${CLEANUP_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n\033[1m── %s ──\033[0m\n' "$1"; }

say "build"
GOCACHE="${GOCACHE:-/tmp/gocache-olympiad}" go build -o "$WORK/sift" ./cmd/sift
GOCACHE="${GOCACHE:-/tmp/gocache-olympiad}" go build -o "$WORK/demo_server" ./examples/demo_server.go
echo "built sift + demo_server"

# Pick a free loopback port so the demo never collides with a running service.
PORT="$(python3 -c 'import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TARGET="127.0.0.1:$PORT"

say "start local target on $TARGET"
"$WORK/demo_server" "$TARGET" >"$WORK/target.log" 2>&1 &
CLEANUP_PIDS+=("$!")
for _ in $(seq 1 50); do
  if curl -fsS -o /dev/null "http://$TARGET/health" 2>/dev/null; then break; fi
  sleep 0.1
done
curl -fsS -o /dev/null "http://$TARGET/health" || { echo "target did not start"; cat "$WORK/target.log"; exit 1; }
echo "target is healthy: http://$TARGET/health"

say "1/2  verifiable measurement (seal, verify, tamper, restore)"
# The target announces its witness key at startup. That line is the only
# out-of-band source a pin may come from - never the bundle being checked.
TARGET_WITNESS_KEY="$(sed -n 's/^.*target witness key: \([0-9a-f]*\).*/\1/p' "$WORK/target.log" | head -n 1)"
DEMO_URL="http://$TARGET/health" SIFT_TARGET_KEY="$TARGET_WITNESS_KEY" bash scripts/demo-verified.sh

say "2/2  URL safety check (offline heuristics; verdict is advisory, not a guarantee)"
check() {
  local url="$1"
  local out code verdict
  set +e
  out="$("$WORK/sift" urlcheck "$url" --offline --json 2>/dev/null)"
  code=$?
  set -e
  verdict="$(printf '%s' "$out" | sed -n 's/.*"verdict": *"\([A-Z]*\)".*/\1/p' | head -1)"
  printf '  %-8s exit=%s  %s\n' "${verdict:-?}" "$code" "$url"
}
check "https://github.com"
check "http://accounts-google.com.verify-login.xyz/signin"
check "https://paypa1.com/login"
check "https://аpple.com"   # Cyrillic 'а' homograph

say "done"
echo "You saw: a load-test result that any third party can verify offline,"
echo "a one-byte edit that the verifier refuses, and a URL check that flags"
echo "look-alike and homograph domains. All of it ran on this machine."
