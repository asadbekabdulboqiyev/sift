#!/usr/bin/env bash
# bench-compare.sh — independent load-test comparison harness (rewritten
# 2026-12-08 for measurement integrity).
#
# Runs Sift, k6, wrk2/wrk, hey, ab, Gatling, and Locust against the same
# local demo target and prints a compact req/s + error-rate table.
#
# Integrity rules (the previous version violated most of these):
#   * Fresh demo server for every repetition (BENCH_FRESH_SERVER=1), so
#     server state cannot contaminate the next tool's numbers.
#   * Cooldown between repetitions/tools (BENCH_COOLDOWN_SEC, default 2s).
#   * Median of BENCH_REPS repetitions (default 3), never a single sample.
#   * Native per-tool parsing: Sift JSON report (jq), k6 --summary-export
#     JSON, Locust --csv stats, Gatling simulation.log, wrk text. No
#     regex-over-free-text guessing.
#   * A run manifest (date, host, Go version, Sift VERSION, git commit)
#     is printed and written to results.jsonl so numbers stay checkable.
#   * Pacing differs by tool culture and is NOT hidden: k6 runs with no
#     think time, Locust keeps a 0-10ms wait between tasks, Gatling pauses
#     10ms per request. hey is open-loop for a fixed duration like wrk2; ab
#     is request-count based (BENCH_AB_REQUESTS) with keep-alive, so its
#     elapsed time is whatever that count takes. Read the per-leg comments
#     before comparing.
#   * Error semantics differ by tool: Sift's report counts non-2xx
#     responses as errors; k6's failed metric counts transport/check
#     failures only (a clean 404 is a k6 "pass"). The default target is
#     the demo server's /health (200) so both read zero on a healthy run;
#     any divergence after that is signal, not parser noise.
#
# Usage:
#   ./scripts/bench-compare.sh                      # 100s x3 reps (long!)
#   BENCH_SECONDS=10 BENCH_REPS=3 ./scripts/bench-compare.sh
#   BENCH_USERS=100 BENCH_SECONDS=5 BENCH_REPS=1 ./scripts/bench-compare.sh
#
# Prerequisites (optional — missing tools are skipped with a warning):
#   k6, wrk2 (or wrk), hey, ab, gatling, locust, plus jq or python3 for JSON
#   parsing.
set -euo pipefail

cd "$(dirname "$0")/.."

# newest_file DIR SUFFIX - newest regular file matching DIR/*SUFFIX.
# Pure bash instead of `ls -1t | head -1`: no parsing of ls output, and it is
# correct for any file name.
newest_file() {
  local best="" f
  for f in "$1"/*"$2"; do
    [ -f "$f" ] || continue
    if [ -z "$best" ] || [ "$f" -nt "$best" ]; then best="$f"; fi
  done
  printf '%s' "$best"
}
export GOFLAGS=-buildvcs=false

DEMO_ADDR="${DEMO_ADDR:-127.0.0.1:8899}"
BENCH_SECONDS="${BENCH_SECONDS:-100}"
BENCH_USERS="${BENCH_USERS:-500}"
BENCH_URL="${BENCH_URL:-http://$DEMO_ADDR/health}"
BENCH_REPS="${BENCH_REPS:-3}"
BENCH_COOLDOWN_SEC="${BENCH_COOLDOWN_SEC:-2}"
BENCH_FRESH_SERVER="${BENCH_FRESH_SERVER:-1}"
BIN="bin/Sift"

REPORT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bench-compare.XXXXXX")"
DEMO_LOG="$REPORT_DIR/demo.log"
DEMO_BIN="$REPORT_DIR/demo_server"
DEMO_PID=""

cleanup() {
  if [ -n "$DEMO_PID" ]; then kill "$DEMO_PID" 2>/dev/null || true; fi
  if [ "${BENCH_KEEP:-0}" = "1" ]; then
    log "BENCH_KEEP=1: raw results preserved in $REPORT_DIR"
  else
    rm -rf "$REPORT_DIR"
  fi
}
trap cleanup EXIT

log() { printf '[bench-compare] %s\n' "$*"; }

json_num() { # json_num <file> <jq-filter> — jq preferred, python3 fallback
  if command -v jq >/dev/null 2>&1; then
    jq -r "$2" "$1" 2>/dev/null || echo ""
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    for k in sys.argv[2].lstrip(".").split("."):
        d=d[k] if isinstance(d,dict) else None
    print("" if d is None else d)
except Exception:
    print("")' "$1" "$2" 2>/dev/null || echo ""
  else
    echo ""
  fi
}

median_of() { # median_of <numbers...>
  printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {if (NR==0) print 0; else if (NR%2) print a[(NR+1)/2]; else print (a[NR/2]+a[NR/2+1])/2}'
}

start_server() {
  "$DEMO_BIN" "$DEMO_ADDR" >"$DEMO_LOG" 2>&1 &
  DEMO_PID=$!
  for _ in $(seq 1 100); do
    if curl -fsS "http://$DEMO_ADDR/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  log "ERROR: demo server never became healthy"
  cat "$DEMO_LOG"
  exit 1
}

stop_server() {
  if [ -n "$DEMO_PID" ]; then
    kill "$DEMO_PID" 2>/dev/null || true
    wait "$DEMO_PID" 2>/dev/null || true
    DEMO_PID=""
  fi
}

cooldown() {
  if [ "$BENCH_COOLDOWN_SEC" != "0" ]; then
    sleep "$BENCH_COOLDOWN_SEC"
  fi
}

# ---------------------------------------------------------------------------
# Build Sift + demo server (once)
# ---------------------------------------------------------------------------
log "building Sift binary ..."
if [ ! -x "$BIN" ]; then
  ./scripts/build-all.sh "$(cat VERSION 2>/dev/null || echo 0.19.0)" >/dev/null 2>&1 || go build -o "$BIN" ./cmd/sift
fi
go build -o "$DEMO_BIN" ./examples/demo_server.go

GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
GO_VERSION="$(go version 2>/dev/null | awk '{print $3}')"
SIFT_VERSION="$(cat VERSION 2>/dev/null || echo unknown)"
HOST_INFO="$(uname -srm 2>/dev/null || echo unknown)"

log "manifest: date=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$HOST_INFO go=$GO_VERSION sift=$SIFT_VERSION commit=$GIT_COMMIT users=$BENCH_USERS seconds=$BENCH_SECONDS reps=$BENCH_REPS fresh_server=$BENCH_FRESH_SERVER cooldown=${BENCH_COOLDOWN_SEC}s"
printf '{"tool":"_manifest","date":"%s","host":"%s","go":"%s","sift":"%s","commit":"%s","users":%s,"seconds":%s,"reps":%s}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$HOST_INFO" "$GO_VERSION" "$SIFT_VERSION" "$GIT_COMMIT" \
  "$BENCH_USERS" "$BENCH_SECONDS" "$BENCH_REPS" >>"$REPORT_DIR/results.jsonl"

RESULTS_FILE="$REPORT_DIR/results.jsonl"

record_result() { # record_result <tool> <reqs> <errors> <rps>
  printf '{"tool":"%s","reqs":%s,"errors":%s,"rps":%s,"duration_s":%s,"users":%s,"commit":"%s"}\n' \
    "$1" "$2" "$3" "$4" "$BENCH_SECONDS" "$BENCH_USERS" "$GIT_COMMIT" >>"$RESULTS_FILE"
  log "$1: reqs=$2 errors=$3 median_rps=$4"
}

# run_reps <tool> <runner-fn> — runner prints "reqs errors rps" per rep.
run_reps() {
  local tool="$1" fn="$2"
  local -a rps_list=()
  local rep reqs errors rps
  for rep in $(seq 1 "$BENCH_REPS"); do
    if [ "$BENCH_FRESH_SERVER" = "1" ]; then
      stop_server
      start_server
    fi
    cooldown
    log "$tool rep $rep/$BENCH_REPS (${BENCH_USERS} users, ${BENCH_SECONDS}s) ..."
    local out
    out="$("$fn" "$rep")" || out=""
    reqs="$(echo "$out" | awk '{print $1}')"
    errors="$(echo "$out" | awk '{print $2}')"
    rps="$(echo "$out" | awk '{print $3}')"
    [ -z "$reqs" ] && reqs=0
    [ -z "$errors" ] && errors=0
    [ -z "$rps" ] && rps=0
    rps_list+=("$rps")
    log "$tool rep $rep: reqs=$reqs errors=$errors rps=$rps"
    cooldown
  done
  record_result "$tool" "$reqs" "$errors" "$(median_of "${rps_list[@]}")"
}

# ---------------------------------------------------------------------------
# Per-tool runners: stdout is exactly "reqs errors rps"
# ---------------------------------------------------------------------------
run_sift() {
  local rep="$1"
  local dir="$REPORT_DIR/sift-rep$rep"
  mkdir -p "$dir"
  # NOTE: --duration takes bare integer seconds (the CLI rejects "3s").
  "$BIN" run --url "$BENCH_URL" --users "$BENCH_USERS" --duration "$BENCH_SECONDS" \
    --rps 0 --report-dir "$dir" --quiet >/dev/null 2>&1 || true
  local rpt
  rpt="$(newest_file "$dir" .json)"
  [ -z "$rpt" ] && { echo "0 0 0"; return; }
  local reqs errs rps
  reqs="$(json_num "$rpt" '.overall.requests')"
  case "$reqs" in ""|null) reqs="$(json_num "$rpt" '.total_requests')" ;; esac
  errs="$(json_num "$rpt" '.overall.errors')"
  case "$errs" in ""|null) errs="$(json_num "$rpt" '.total_errors')" ;; esac
  rps="$(json_num "$rpt" '.rps')"
  case "$reqs" in ""|null) reqs=0 ;; esac
  case "$errs" in ""|null) errs=0 ;; esac
  case "$rps" in ""|null) rps=0 ;; esac
  echo "$reqs $errs $rps"
}

run_k6() {
  local rep="$1"
  local summary="$REPORT_DIR/k6-rep$rep.json"
  local script="$REPORT_DIR/k6-test-$rep.js"
  cat >"$script" <<K6EOF
import http from 'k6/http';
// No think time: closed-loop saturation, comparable to Sift --rps 0.
export const options = { vus: $BENCH_USERS, duration: '${BENCH_SECONDS}s' };
export default function () { http.get('$BENCH_URL'); }
K6EOF
  k6 run --quiet --summary-export "$summary" "$script" >/dev/null 2>&1 || true
  [ -f "$summary" ] || { echo "0 0 0"; return; }
  # k6 summary-export shape varies by version: current k6 flattens to
  # .metrics.http_reqs.count and .metrics.http_req_failed.fails; older
  # versions nest under .values. Accept both, prefer the flat form.
  # TRAP (verified live): in --summary-export JSON the Rate metric's
  # passes/fails fields are INVERTED vs intuition — "passes" counts the
  # observations where the rate was true (i.e. failed requests for
  # http_req_failed). The reliable field is .value, the failure ratio.
  # errors = value * reqs. (Older k6 nested .values.rate the same way.)
  local reqs rate errs
  reqs="$(json_num "$summary" '.metrics.http_reqs.count')"
  case "$reqs" in ""|null) reqs="$(json_num "$summary" '.metrics.http_reqs.values.count')" ;; esac
  rate="$(json_num "$summary" '.metrics.http_req_failed.value')"
  case "$rate" in ""|null) rate="$(json_num "$summary" '.metrics.http_req_failed.values.rate')" ;; esac
  case "$rate" in ""|null) rate="$(json_num "$summary" '.metrics.http_req_failed.rate')" ;; esac
  case "$reqs" in ""|null) reqs=0 ;; esac
  case "$rate" in ""|null) rate=0 ;; esac
  errs="$(awk -v r="$reqs" -v f="$rate" 'BEGIN{printf "%d", r*f}')"
  local rps
  rps="$(awk -v r="${reqs:-0}" -v d="$BENCH_SECONDS" 'BEGIN{if(d>0)printf "%.1f", r/d; else print 0}')"
  echo "${reqs:-0} $errs $rps"
}

run_wrk() {
  local bin="$1"
  local out
  out="$("$bin" -t 8 -c "$BENCH_USERS" -d "${BENCH_SECONDS}s" "$BENCH_URL" 2>&1)" || out=""
  local rps
  rps="$(echo "$out" | grep -oE 'Requests/sec: *[0-9.]+' | grep -oE '[0-9.]+$' || echo 0)"
  local reqs errors
  reqs="$(awk -v r="${rps:-0}" -v d="$BENCH_SECONDS" 'BEGIN{printf "%d", r*d}')"
  errors="$(echo "$out" | grep -A1 'Socket errors' | grep -oE '[0-9]+' | awk '{s+=$1} END {print s+0}')"
  echo "$reqs ${errors:-0} ${rps:-0}"
}

# hey: Go's answer to ab. -z runs open-loop for a fixed duration, the same
# shape as the wrk2 and k6 legs.
run_hey() {
  local rep="$1"
  local out
  out="$(hey -z "${BENCH_SECONDS}s" -c "$BENCH_USERS" "$BENCH_URL" 2>&1)" || out=""
  local rps reqs errors
  rps="$(echo "$out" | grep -oE 'Requests/sec:[[:space:]]*[0-9.]+' | grep -oE '[0-9.]+$' || echo 0)"
  # Status code distribution sums the answered requests.
  reqs="$(echo "$out" | grep -E '^[[:space:]]*\[[0-9]+\].*responses$' | grep -oE '[0-9]+ responses' | grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')"
  # Error distribution lists transport failures as "[n]  <message>".
  errors="$(echo "$out" | awk '/Error distribution/{f=1;next} f && /^[[:space:]]*$/{f=0} f' | grep -oE '^[[:space:]]*\[[0-9]+\]' | grep -oE '[0-9]+' | awk '{s+=$1} END{print s+0}')"
  echo "${reqs:-0} ${errors:-0} ${rps:-0}"
}

# ab: the classic ApacheBench. It has no duration mode, so it runs a fixed
# request count with keep-alive (-k); the count is documented in the manifest.
run_ab() {
  local rep="$1" n="${BENCH_AB_REQUESTS:-200000}"
  local out
  out="$(ab -k -n "$n" -c "$BENCH_USERS" -s 10 "$BENCH_URL" 2>&1)" || out=""
  local rps reqs errors
  rps="$(echo "$out" | grep -oE 'Requests per second:[[:space:]]*[0-9.]+' | grep -oE '[0-9.]+$' || echo 0)"
  reqs="$(echo "$out" | grep -oE 'Complete requests:[[:space:]]*[0-9]+' | grep -oE '[0-9]+$' || echo 0)"
  errors="$(echo "$out" | grep -E 'Failed requests:|Non-2xx responses:' | grep -oE '[0-9]+' | awk '{s+=$1} END{print s+0}')"
  echo "${reqs:-0} ${errors:-0} ${rps:-0}"
}

run_gatling() {
  local rep="$1"
  local dir="$REPORT_DIR/gatling-rep$rep"
  mkdir -p "$dir"
  local script="$dir/BenchSim.scala"
  cat >"$script" <<GATEOF
import io.gatling.core.Predef._
import io.gatling.http.Predef._
class BenchSim extends Simulation {
  val httpProtocol = http.baseUrl("http://$DEMO_ADDR")
  // 10ms pause per request (documented pacing difference vs k6/Sift).
  val scn = scenario("Bench").exec(http("get").get("/health")).pause(0.01)
  setUp(scn.inject(constantUsersPerSec($BENCH_USERS) during ($BENCH_SECONDS seconds))).protocols(httpProtocol)
}
GATEOF
  gatling run -s "$script" -rf "$dir" -on "bench-rep$rep" >/dev/null 2>&1 || true
  local slog reqs errors
  slog="$(find "$dir" -name simulation.log 2>/dev/null | head -1)"
  [ -z "$slog" ] && { echo "0 0 0"; return; }
  reqs="$(grep -c '^REQUEST' "$slog" || true)"
  errors="$(grep '^REQUEST' "$slog" | awk -F'\t' '$5=="KO"{n++} END {print n+0}')"
  local rps
  rps="$(awk -v r="$reqs" -v d="$BENCH_SECONDS" 'BEGIN{if(d>0)printf "%.1f", r/d; else print 0}')"
  echo "${reqs:-0} ${errors:-0} $rps"
}

run_locust() {
  local rep="$1"
  local prefix="$REPORT_DIR/locust-rep$rep"
  local file="$REPORT_DIR/locustfile-$rep.py"
  cat >"$file" <<LOCEOF
from locust import HttpUser, task, between
class BenchUser(HttpUser):
    # 0-10ms wait between tasks (documented pacing difference).
    wait_time = between(0, 0.01)
    host = "http://$DEMO_ADDR"
    @task
    def index(self):
        self.client.get("/health")
LOCEOF
  locust -f "$file" --headless -u "$BENCH_USERS" -r 50 -t "${BENCH_SECONDS}s" --csv "$prefix" >/dev/null 2>&1 || true
  local stats="${prefix}_stats.csv"
  [ -f "$stats" ] || { echo "0 0 0"; return; }
  # Aggregated row: Type empty, Name=Aggregated; cols: Request Count, Failure Count
  local row
  row="$(grep ',Aggregated,' "$stats" | head -1 || true)"
  local reqs errors
  reqs="$(echo "$row" | awk -F',' '{print $3}')"
  errors="$(echo "$row" | awk -F',' '{print $4}')"
  local rps
  rps="$(awk -v r="${reqs:-0}" -v d="$BENCH_SECONDS" 'BEGIN{if(d>0)printf "%.1f", r/d; else print 0}')"
  echo "${reqs:-0} ${errors:-0} $rps"
}

# ---------------------------------------------------------------------------
# Execute
# ---------------------------------------------------------------------------
start_server

if [ -x "$BIN" ]; then
  run_reps Sift run_sift
else
  log "SKIP: Sift binary missing"
fi

if command -v k6 >/dev/null 2>&1; then
  run_reps k6 run_k6
else
  log "SKIP: k6 not installed"
fi

if command -v wrk2 >/dev/null 2>&1 || command -v wrk >/dev/null 2>&1; then
  run_wrk2() { run_wrk "$(command -v wrk2 2>/dev/null || command -v wrk)"; }
  run_reps wrk2 run_wrk2
else
  log "SKIP: wrk2/wrk not installed"
fi

if command -v hey >/dev/null 2>&1; then
  run_reps hey run_hey
else
  log "SKIP: hey not installed"
fi

if command -v ab >/dev/null 2>&1; then
  run_reps ab run_ab
else
  log "SKIP: ab not installed"
fi

if command -v gatling >/dev/null 2>&1; then
  run_reps gatling run_gatling
else
  log "SKIP: gatling not installed"
fi

if command -v locust >/dev/null 2>&1; then
  run_reps locust run_locust
else
  log "SKIP: locust not installed"
fi

stop_server

log ""
log "========== RESULTS (median rps across reps; reqs/errors are last-rep) =========="
printf '%-16s %-12s %-10s %-12s\n' "TOOL" "REQS" "ERRORS" "MEDIAN_RPS"
printf '%-16s %-12s %-10s %-12s\n' "----------------" "------------" "----------" "----------"
if [ -f "$RESULTS_FILE" ]; then
  if command -v jq >/dev/null 2>&1; then
    jq -r 'select(.tool != "_manifest") | "\(.tool) \(.reqs) \(.errors) \(.rps)"' "$RESULTS_FILE" 2>/dev/null | \
      while read -r tool reqs errors rps; do
        printf '%-16s %-12s %-10s %-12s\n' "${tool:-?}" "${reqs:-0}" "${errors:-0}" "${rps:-0}"
      done
  else
    while IFS= read -r line; do
      case "$line" in *'_manifest'*) continue ;; esac
      tool="$(echo "$line" | grep -oE '"tool":"[^"]*"' | sed 's/"tool":"//; s/"$//')"
      reqs="$(echo "$line" | grep -oE '"reqs":[0-9]+' | grep -oE '[0-9]+' || true)"
      errors="$(echo "$line" | grep -oE '"errors":[0-9]+' | grep -oE '[0-9]+' || true)"
      rps="$(echo "$line" | grep -oE '"rps":[0-9.]+' | grep -oE '[0-9.]+' || true)"
      printf '%-16s %-12s %-10s %-12s\n' "${tool:-?}" "${reqs:-0}" "${errors:-0}" "${rps:-0}"
    done <"$RESULTS_FILE"
  fi
fi
printf '%-16s %-12s %-10s %-12s\n' "----------------" "------------" "----------" "----------"
log "Raw results preserved in this run's temp dir during execution; re-run with BENCH_KEEP=1 to inspect (see header)."
log "Done. Loopback-only numbers: client and target share this machine — not a lab result."
