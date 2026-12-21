// SPDX-License-Identifier: Apache-2.0
//
// xray.c - the Sift X-Ray eBPF sensor.
//
// Three probe groups, all on stable tracepoints (the layouts below are the
// tracepoint formats, so the same object runs on every kernel that has the
// tracepoint - CO-RE without vmlinux.h):
//
//   TCP     tcp_retransmit_skb, inet_sock_set_state -> connect latency,
//           retransmissions and the downstream port (e.g. 5432)
//   syscalls read/write/futex enter+exit -> per-PID I/O and lock latency
//   IAST    execve/openat -> child process spawn and sensitive file access
//
// Records are 128 bytes (see internal/xray/probe.go for the Go decoder):
//   0 u32 kind  4 u32 pid  8 u64 latency_ns  16 u64 bytes
//   24 u16 port  26 u16 family  28 u32 reserved
//   32 char comm[16]  48 char path[80]
//
// Build: scripts/build-ebpf.sh (clang -target bpf; no kernel headers needed).

#include "bpf_helpers.h"

#define KIND_TCP_CONNECT 1
#define KIND_TCP_RETRANSMIT 2
#define KIND_TCP_DROP 3
#define KIND_READ 4
#define KIND_WRITE 5
#define KIND_FUTEX 6
#define KIND_EXECVE 7
#define KIND_OPENAT 8

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2

#define SLOW_NS 1000000ULL /* 1 ms: below this an event is noise */

struct event {
  __u32 kind;
  __u32 pid;
  __u64 latency_ns;
  __u64 bytes;
  __u16 port;
  __u16 family;
  __u32 reserved;
  char comm[16];
  char path[80];
};

/* The record layout is a cross-language ABI: the Go decoder in
 * internal/xray/probe.go reads these exact offsets. */
_Static_assert(sizeof(struct event) == 128, "event record must be 128 bytes");
_Static_assert(__builtin_offsetof(struct event, latency_ns) == 8, "latency offset");
_Static_assert(__builtin_offsetof(struct event, port) == 24, "port offset");
_Static_assert(__builtin_offsetof(struct event, comm) == 32, "comm offset");
_Static_assert(__builtin_offsetof(struct event, path) == 48, "path offset");

/* Ring buffer of decoded events (Go: objects.Events). */
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* Connect start times keyed by socket pointer. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, __u64);
  __type(value, __u64);
} connect_start SEC(".maps");

/* Power-of-two connect latency histogram (bucket -> count). */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, __u32);
  __type(value, __u64);
} connect_hist SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, __u64);
  __type(value, __u64);
} read_start SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, __u64);
  __type(value, __u64);
} write_start SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, __u64);
  __type(value, __u64);
} futex_start SEC(".maps");

/* Tracepoint context layouts (include/trace/events/...). The first member is
 * the 8-byte common header, named "unused" here. */
struct trace_event_raw_sys_enter {
  unsigned long long unused;
  long id;
  unsigned long args[6];
};

struct trace_event_raw_sys_exit {
  unsigned long long unused;
  long id;
  long ret;
};

struct trace_event_raw_tcp_event_sk_skb {
  unsigned long long unused;
  const void *skbaddr;
  const void *skaddr;
  int state;
  __u16 sport;
  __u16 dport;
  __u16 family;
  __u8 saddr[4];
  __u8 daddr[4];
  __u8 saddr_v6[16];
  __u8 daddr_v6[16];
};

struct trace_event_raw_inet_sock_set_state {
  unsigned long long unused;
  const void *skaddr;
  int oldstate;
  int newstate;
  __u16 sport;
  __u16 dport;
  __u16 family;
  __u16 protocol;
  __u8 saddr[4];
  __u8 daddr[4];
  __u8 saddr_v6[16];
  __u8 daddr_v6[16];
};

static __always_inline void fill(struct event *e, __u32 kind) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  e->kind = kind;
  e->pid = (__u32)(pid_tgid >> 32);
  bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline void emit(struct event *e) {
  bpf_ringbuf_output(&events, e, sizeof(*e), 0);
}

/* ------------------------------- TCP ------------------------------------- */

SEC("tracepoint/tcp/tcp_retransmit_skb")
int handle_tcp_retransmit(struct trace_event_raw_tcp_event_sk_skb *ctx) {
  struct event e = {};
  fill(&e, KIND_TCP_RETRANSMIT);
  e.port = ctx->dport;
  e.family = ctx->family;
  emit(&e);
  return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_tcp_state(struct trace_event_raw_inet_sock_set_state *ctx) {
  __u64 key = (__u64)ctx->skaddr;
  __u64 now = bpf_ktime_get_ns();
  if (ctx->newstate == TCP_SYN_SENT) {
    bpf_map_update_elem(&connect_start, &key, &now, BPF_ANY);
    return 0;
  }
  if (ctx->newstate != TCP_ESTABLISHED) {
    return 0;
  }
  __u64 *start = bpf_map_lookup_elem(&connect_start, &key);
  if (!start) {
    return 0;
  }
  __u64 delta = now - *start;
  bpf_map_delete_elem(&connect_start, &key);

  struct event e = {};
  fill(&e, KIND_TCP_CONNECT);
  e.port = ctx->dport;
  e.family = ctx->family;
  e.latency_ns = delta;
  emit(&e);

  /* ceil(log2(delta)) without a loop: the verifier sees straight-line code. */
  __u32 bucket = 0;
  __u64 d = delta;
  if (d > 0xffffffffULL) { bucket += 32; d >>= 32; }
  if (d > 0xffffULL) { bucket += 16; d >>= 16; }
  if (d > 0xffULL) { bucket += 8; d >>= 8; }
  if (d > 0xfULL) { bucket += 4; d >>= 4; }
  if (d > 0x3ULL) { bucket += 2; d >>= 2; }
  if (d > 0x1ULL) { bucket += 1; }
  __u64 *count = bpf_map_lookup_elem(&connect_hist, &bucket);
  if (count) {
    __sync_fetch_and_add(count, 1);
  } else {
    __u64 one = 1;
    bpf_map_update_elem(&connect_hist, &bucket, &one, BPF_ANY);
  }
  return 0;
}

/* ---------------------------- read/write --------------------------------- */

SEC("tracepoint/syscalls/sys_enter_read")
int handle_read_enter(struct trace_event_raw_sys_enter *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&read_start, &key, &ts, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_read")
int handle_read_exit(struct trace_event_raw_sys_exit *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 *start = bpf_map_lookup_elem(&read_start, &key);
  if (!start) {
    return 0;
  }
  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&read_start, &key);
  if (delta < SLOW_NS) {
    return 0;
  }
  struct event e = {};
  fill(&e, KIND_READ);
  e.latency_ns = delta;
  if (ctx->ret > 0) {
    e.bytes = (__u64)ctx->ret;
  }
  emit(&e);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int handle_write_enter(struct trace_event_raw_sys_enter *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&write_start, &key, &ts, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_write")
int handle_write_exit(struct trace_event_raw_sys_exit *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 *start = bpf_map_lookup_elem(&write_start, &key);
  if (!start) {
    return 0;
  }
  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&write_start, &key);
  if (delta < SLOW_NS) {
    return 0;
  }
  struct event e = {};
  fill(&e, KIND_WRITE);
  e.latency_ns = delta;
  if (ctx->ret > 0) {
    e.bytes = (__u64)ctx->ret;
  }
  emit(&e);
  return 0;
}

/* ------------------------------ futex ------------------------------------ */

SEC("tracepoint/syscalls/sys_enter_futex")
int handle_futex_enter(struct trace_event_raw_sys_enter *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&futex_start, &key, &ts, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_futex")
int handle_futex_exit(struct trace_event_raw_sys_exit *ctx) {
  __u64 key = bpf_get_current_pid_tgid();
  __u64 *start = bpf_map_lookup_elem(&futex_start, &key);
  if (!start) {
    return 0;
  }
  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&futex_start, &key);
  if (delta < SLOW_NS) {
    return 0;
  }
  struct event e = {};
  fill(&e, KIND_FUTEX);
  e.latency_ns = delta;
  emit(&e);
  return 0;
}

/* ------------------------------- IAST ------------------------------------ */

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx) {
  struct event e = {};
  fill(&e, KIND_EXECVE);
  bpf_probe_read_user_str(&e.path, sizeof(e.path), (const void *)ctx->args[0]);
  emit(&e);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
  struct event e = {};
  fill(&e, KIND_OPENAT);
  bpf_probe_read_user_str(&e.path, sizeof(e.path), (const void *)ctx->args[1]);
  emit(&e);
  return 0;
}

char _license[] SEC("license") = "GPL";
