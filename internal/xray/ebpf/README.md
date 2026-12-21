# Sift X-Ray eBPF sensor

The Linux kernel sensor behind `sift run --xray-deep`. It emits attributed
events (PID, process, downstream port, latency) that the deterministic
correlation engine in `internal/xray` turns into a root-cause verdict.

## Build tags and fallback

The loader is compiled only with `-tags ebpf` on Linux:

```
GOOS=linux go build -tags ebpf ./...
```

Every other build (default Linux, macOS, Windows) uses the explicit fallback
collector and reports `EBPF: FALLBACK` with the reason. The load test never
depends on a probe being present.

## Building the probe object

The probes live in `bpf/xray.c`. They are compiled **once on a build host** -
the target host never needs a compiler:

```
# on Linux with LLVM clang (scripts/build-ebpf.sh checks the BPF target)
scripts/build-ebpf.sh internal/xray/ebpf/bpf/xray.o
```

`bpf/xray.o` is checked in and embedded in the binary, so the target host never
needs clang, LLVM or kernel headers. Rebuild it when `xray.c` changes
(`make ebpf`). `go test -tags ebpf ./internal/xray/ebpf/` validates the
checked-in object against the loader's map/program names on any platform.

The C file defines the tracepoint layouts it reads and `bpf_helpers.h`
declares the helper functions it calls, so no kernel headers, libbpf or
`vmlinux.h` are needed. The probes are tracepoints only, which is what makes
that possible: their formats are stable kernel ABI.

The loader uses the embedded object by default; `--ebpf-object <path>` (or
`SIFT_EBPF_OBJECT`) overrides it with a locally rebuilt one.

## Privileges

Loading needs `CAP_BPF` + `CAP_PERFMON` (or root / `CAP_SYS_ADMIN` on older
kernels). Without them the factory declines to load and the run falls back
with a stated reason - it never fails the load test.

## Probes

| Group | Tracepoints | What it answers |
|---|---|---|
| TCP | `tcp/tcp_retransmit_skb`, `sock/inet_sock_set_state` | connect latency, retransmits, which downstream port (e.g. PostgreSQL :5432) |
| Syscalls | `syscalls/sys_{enter,exit}_{read,write,futex}` | per-PID disk I/O and lock-wait latency |
| IAST | `syscalls/sys_enter_{execve,openat}` | child shells/downloaders spawned and sensitive files read during an authorized test |

## Event ABI

128-byte little-endian records (also asserted at C compile time):

| Offset | Field |
|---|---|
| 0 | `u32 kind` (1 connect, 2 retransmit, 3 drop, 4 read, 5 write, 6 futex, 7 execve, 8 openat) |
| 4 | `u32 pid` |
| 8 | `u64 latency_ns` |
| 16 | `u64 bytes` |
| 24 | `u16 port` |
| 26 | `u16 family` |
| 28 | `u32 reserved` |
| 32 | `char comm[16]` |
| 48 | `char path[80]` |

`xray.DecodeEvent` in `internal/xray/probe.go` is the Go side of this ABI and
is tested with crafted records on every platform.
