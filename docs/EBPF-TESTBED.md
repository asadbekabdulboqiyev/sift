# The eBPF Linux testbed

Roadmap item 1.1. The probes compile and load-check anywhere, but only a real
Linux kernel can prove they pass the verifier and drop packets. This is the
exact procedure the harness (`scripts/verify-ebpf-linux.sh`) expects.

## Requirements

- Linux kernel 5.4+ (5.15+ recommended; the tracepoints used are stable ABI).
- Root, or `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` (kernel 5.8+).
- `go`, `python3`; `clang` with the BPF target only if you want to rebuild the
  objects (`make ebpf`). The checked-in `xray.o` and `xdp_shield.o` are enough.
- Enough memlock (`ulimit -l unlimited` or `LimitMEMLOCK=infinity`).

## Option A - an Ubuntu host (22.04 / 24.04)

```bash
git clone <repo> && cd sift
sudo apt-get install -y golang-go python3 clang llvm
sudo bash scripts/verify-ebpf-linux.sh
```

## Option B - Lima (macOS host, Linux VM)

```bash
limactl start --name=sift-ebpf template://ubuntu
limactl shell sift-ebpf sudo apt-get install -y golang-go python3 clang llvm
limactl shell sift-ebpf -- sudo bash /path/to/sift/scripts/verify-ebpf-linux.sh
```

The VM has its own kernel, so loading BPF inside it as root is the real thing.

## Option C - privileged Docker

```bash
docker run --rm -it --privileged -v "$PWD:/src" -w /src golang:1.26-bookworm \
  bash -c "apt-get update && apt-get install -y clang llvm python3 && bash scripts/verify-ebpf-linux.sh"
```

`--privileged` is required: the container must be able to call `bpf(2)` and
attach XDP on the shared kernel.

## Option D - the GitHub-hosted Ubuntu runner (what produced the proof)

A macOS workstation has neither a Linux host nor a Docker daemon, but the
repository's CI runner is a real Linux VM. `.github/workflows/ebpf-verify.yml`
runs `scripts/verify-ebpf-linux.sh` as root there (on demand and weekly) and
uploads the JSON proof plus the rebuilt objects as an artifact:

```bash
gh workflow run ebpf-verify.yml
gh run watch $(gh run list --workflow=ebpf-verify.yml --limit 1 --json databaseId -q '.[0].databaseId') --exit-status
gh run download <run-id> -n ebpf-verification-proof -D /tmp/ebpf-proof
```

The runner has a working clang, so it rebuilds `xray.o` and `xdp_shield.o`
from the C sources - a macOS clang cannot target BPF, so the checked-in
objects are refreshed from that artifact. `docs/proofs/ebpf-verification-proof.json`
is the committed result (kernel 7.0.0-1024-azure, x86_64).

## What success looks like

The harness loads both objects, attaches every probe, triggers synthetic
execve/openat events, runs XDP test packets and prints one line:

```
HARNESS-RESULT {"xdp_blocked_drop":true,"xdp_fresh_pass":true,"verifier_errors":0,...}
```

and writes `ebpf-verification-proof.json` with `"verified": true`. That file is
committed under `docs/proofs/` (roadmap 1.3).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `operation not permitted` while loading | run as root, or grant `CAP_BPF,CAP_PERFMON`; check `kernel.unprivileged_bpf_disabled` |
| `locked memory limit exceeded` | `ulimit -l unlimited` before running |
| `no such file or directory` for a tracepoint | the kernel lacks that tracepoint/config; record it and open an issue |
| verifier rejects a program | this is the finding: the harness fails with the verifier log, fix the C and rebuild |
