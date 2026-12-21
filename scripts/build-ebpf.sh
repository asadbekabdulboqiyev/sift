#!/usr/bin/env bash
#
# build-ebpf.sh - compile the Sift X-Ray eBPF probes.
#
# Runs on a *build* host with a clang that has the BPF backend. The target host
# needs nothing: the resulting object is loaded by `sift run --xray-deep
# --ebpf-object <file>` (or SIFT_EBPF_OBJECT), never compiled there.
#
# No kernel headers, libbpf or vmlinux.h are needed: bpf/xray.c defines the
# tracepoint layouts it reads and bpf_helpers.h declares the helpers it calls.
#
# Usage: scripts/build-ebpf.sh [--only xray|xdp]
# Exit:  0 on success, 1 when clang cannot target BPF (e.g. Apple clang).

set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bpf_dir="$repo_root/internal/xray/ebpf/bpf"
only=""
if [[ "${1:-}" == "--only" && -n "${2:-}" ]]; then
  only="$2"
fi

command -v clang >/dev/null 2>&1 || { echo "build-ebpf: clang is required" >&2; exit 1; }

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) bpf_arch=x86 ;;
  aarch64|arm64) bpf_arch=arm64 ;;
  armv7l|arm) bpf_arch=arm ;;
  ppc64le) bpf_arch=powerpc ;;
  s390x) bpf_arch=s390 ;;
  riscv64) bpf_arch=riscv ;;
  *) echo "build-ebpf: unsupported architecture $arch" >&2; exit 1 ;;
esac

if ! echo 'int x;' | clang -target bpf -x c -c - -o /dev/null 2>/dev/null; then
  echo "build-ebpf: this clang cannot target bpf (Apple clang cannot); run this on Linux with LLVM clang" >&2
  exit 1
fi

build_one() {
  local name="$1"
  if [[ -n "$only" && "$only" != "$name" ]]; then
    return 0
  fi
  clang -O2 -g -target bpf -D__TARGET_ARCH_"$bpf_arch" -Wall -Werror \
    -I "$bpf_dir" \
    -c "$bpf_dir/$name.c" -o "$bpf_dir/$name.o"
  echo "build-ebpf: wrote $bpf_dir/$name.o"
}

build_one xray
build_one xdp_shield
