// SPDX-License-Identifier: Apache-2.0
//
// xdp_shield.c - the Sift Shield kernel datapath.
//
// One XDP program at the NIC driver: a blocked source IP is dropped before it
// ever allocates an skb, and a token bucket in kernel space absorbs SYN/HTTP
// floods without waking a Go goroutine. Userspace (internal/shield through
// internal/xray/ebpf) keeps three maps in sync:
//
//   blocked_ips  LRU hash, key IPv4 (__u32, network order), value
//                {expires_ns, reason, rule}: entries expire on their own, so a
//                lost userspace process cannot leave a permanent block.
//   rate_limit   LRU hash, per source IP token bucket {tokens_milli, last_ns}.
//   config       array[1] {rate_milli_per_sec, burst_milli, ttl_ns, enabled}.
//   stats        array: 0 passed, 1 blocked_ip, 2 blocked_rate.
//
// Build: scripts/build-ebpf.sh (clang -target bpf); the object is embedded and
// needs no kernel headers (the few kernel structs used are stable ABI and are
// declared here).

#include "bpf_helpers.h"

#define ETH_P_IP 0x0800
#define XDP_PASS 2
#define XDP_DROP 1
#define TOKEN_COST_MILLI 1000ULL /* one packet costs one token */

/* Kernel ABI structs (include/uapi/linux/bpf.h, if_ether.h, ip.h). */
struct xdp_md {
  __u32 data;
  __u32 data_end;
  __u32 data_meta;
  __u32 ingress_ifindex;
  __u32 rx_queue_index;
  __u32 egress_ifindex;
};

struct ethhdr {
  __u8 h_dest[6];
  __u8 h_source[6];
  __u16 h_proto;
};

struct iphdr {
  __u8 ihl_version;
  __u8 tos;
  __u16 tot_len;
  __u16 id;
  __u16 frag_off;
  __u8 ttl;
  __u8 protocol;
  __u16 check;
  __u32 saddr;
  __u32 daddr;
};

struct block_entry {
  __u64 expires_ns;
  __u32 reason;
  __u32 rule;
};

struct bucket {
  __u64 tokens_milli;
  __u64 last_ns;
};

struct config {
  __u64 rate_milli_per_sec;
  __u64 burst_milli;
  __u64 ttl_ns;
  __u64 enabled;
};

_Static_assert(sizeof(struct block_entry) == 16, "block entry layout");
_Static_assert(sizeof(struct bucket) == 16, "bucket layout");
_Static_assert(sizeof(struct config) == 32, "config layout");
_Static_assert(sizeof(struct iphdr) == 20, "iphdr is the 20-byte fixed header");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, __u32);
  __type(value, struct block_entry);
} blocked_ips SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, __u32);
  __type(value, struct bucket);
} rate_limit SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct config);
} config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 4);
  __type(key, __u32);
  __type(value, __u64);
} stats SEC(".maps");

static __always_inline __u16 bswap16(__u16 v) { return (__u16)((v >> 8) | (v << 8)); }
static __always_inline __u32 bswap32(__u32 v) { return __builtin_bswap32(v); }

/* Userspace keys the maps with the address as a big-endian integer
   (shield.IPv4Key), and the Ethernet type is stored network-order, so both
   are converted from the packet's byte order to host order here. On a
   big-endian host the macros are no-ops. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define NTOHS(v) bswap16(v)
#define NTOHL(v) bswap32(v)
#else
#define NTOHS(v) (v)
#define NTOHL(v) (v)
#endif

static __always_inline void bump(__u32 idx) {
  __u64 *v = bpf_map_lookup_elem(&stats, &idx);
  if (v) {
    __sync_fetch_and_add(v, 1);
  }
}

SEC("xdp")
int xdp_shield(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) {
    return XDP_PASS;
  }
  if (eth->h_proto != NTOHS(ETH_P_IP)) {
    return XDP_PASS;
  }
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) {
    return XDP_PASS;
  }
  __u32 zero = 0;
  struct config *cfg = bpf_map_lookup_elem(&config, &zero);
  if (!cfg || !cfg->enabled) {
    return XDP_PASS;
  }

  __u32 src = NTOHL(ip->saddr);
  __u64 now = bpf_ktime_get_ns();

  /* 1. Pinned blocklist, with self-expiry. */
  struct block_entry *blocked = bpf_map_lookup_elem(&blocked_ips, &src);
  if (blocked) {
    if (blocked->expires_ns > now) {
      bump(1);
      return XDP_DROP;
    }
    bpf_map_delete_elem(&blocked_ips, &src);
  }

  /* 2. Token bucket per source. */
  struct bucket *b = bpf_map_lookup_elem(&rate_limit, &src);
  if (!b) {
    struct bucket fresh = {.tokens_milli = cfg->burst_milli, .last_ns = now};
    bpf_map_update_elem(&rate_limit, &src, &fresh, BPF_ANY);
    b = bpf_map_lookup_elem(&rate_limit, &src);
    if (!b) {
      return XDP_PASS;
    }
  }
  __u64 elapsed = now - b->last_ns;
  __u64 tokens = b->tokens_milli + elapsed * cfg->rate_milli_per_sec / 1000000000ULL;
  if (tokens > cfg->burst_milli) {
    tokens = cfg->burst_milli;
  }
  b->last_ns = now;
  if (tokens < TOKEN_COST_MILLI) {
    b->tokens_milli = tokens;
    bump(2);
    return XDP_DROP;
  }
  b->tokens_milli = tokens - TOKEN_COST_MILLI;
  bump(0);
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
