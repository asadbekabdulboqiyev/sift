#!/usr/bin/env bash
#
# verify-ebpf-linux.sh - verify the Sift kernel programs on a real Linux kernel.
#
# Runs on Linux as root (or with CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON):
#   1. rebuilds xray.o and xdp_shield.o when clang can target bpf (the checked-in
#      objects are used otherwise - the target host never needs a compiler);
#   2. loads both objects into the kernel and fails on any verifier error;
#   3. triggers synthetic execve/openat IAST events and XDP drops via
#      BPF_PROG_TEST_RUN;
#   4. writes a JSON verification proof.
#
# Testbeds: an Ubuntu 22.04/24.04 host, or a privileged VM/container:
#   lima:   limactl start --name=sift-ebpf template://ubuntu && \
#           limactl shell sift-ebpf sudo bash scripts/verify-ebpf-linux.sh
#   docker: docker run --rm -it --privileged -v "$PWD:/src" -w /src \
#           golang:1.26-bookworm bash scripts/verify-ebpf-linux.sh
#
# Usage: sudo bash scripts/verify-ebpf-linux.sh [proof.json]
# Exit:  0 verified, 1 failed/unsupported.

set -uo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root" || exit 1
proof="${1:-ebpf-verification-proof.json}"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "verify-ebpf-linux: needs Linux (this is $(uname -s)); use Lima or a privileged Docker container" >&2
  exit 1
fi
if [[ "${EUID}" -ne 0 ]]; then
  if ! (command -v capsh >/dev/null && grep -qE 'cap_bpf|cap_sys_admin' < <(capsh --print 2>/dev/null)); then
    echo "verify-ebpf-linux: needs root or CAP_BPF/CAP_PERFMON/CAP_NET_ADMIN" >&2
    exit 1
  fi
fi
command -v go >/dev/null || { echo "verify-ebpf-linux: go is required" >&2; exit 1; }

# Rebuild only when clang can target bpf; the checked-in objects are the
# default so a build machine without LLVM still verifies.
if command -v clang >/dev/null && echo 'int x;' | clang -target bpf -x c -c - -o /dev/null 2>/dev/null; then
  bash scripts/build-ebpf.sh || { echo "verify-ebpf-linux: object build failed" >&2; exit 1; }
else
  echo "verify-ebpf-linux: clang cannot target bpf here; using the checked-in objects"
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test -tags ebpf -count=1 -run 'TestKernelHarness' -v ./internal/xray/ebpf/ 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
harness=$(grep -m1 '^HARNESS-RESULT ' "$log" | sed 's/^HARNESS-RESULT //')

python3 - "$proof" "$status" "$harness" <<'PY'
import datetime, json, os, platform, sys
proof, status, harness = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    result = json.loads(harness) if harness else None
except ValueError:
    result = None
doc = {
    "format": "sift-ebpf-verification/v1",
    "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "host": platform.node(),
    "platform": platform.platform(),
    "kernel": platform.release(),
    "go_test_exit": status,
    "harness": result,
    "verified": status == 0 and result is not None,
}
with open(proof, "w") as fh:
    json.dump(doc, fh, indent=2)
print(("verify-ebpf-linux: VERIFIED" if doc["verified"] else "verify-ebpf-linux: NOT VERIFIED") + f" -> {proof}")
sys.exit(0 if doc["verified"] else 1)
PY
