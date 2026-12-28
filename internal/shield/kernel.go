package shield

// kernel.go - the userspace half of the XDP datapath.
//
// The XDP program in internal/xray/ebpf/bpf/xdp_shield.c is the datapath; this
// file owns the model it mirrors:
//
//	Blocklist   the bounded, expiring set of blocked attackers (the kernel map
//	            is an LRU hash with the same TTL semantics);
//	TokenBucket the exact rate-limit arithmetic the program runs, so a test can
//	            pin it without a kernel;
//	SyncPlan    the delta between what userspace wants blocked and what the
//	            kernel currently holds (adds and deletes, deterministic order).
//
// None of it needs a kernel: the ebpf-tagged attacher in internal/xray/ebpf
// consumes these values, and every other build uses the fallback.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// KernelBlock is one attacker pinned in the XDP blocklist.
type KernelBlock struct {
	IP        netip.Addr `json:"ip"`
	ExpiresAt time.Time  `json:"expires_at"`
	Reason    string     `json:"reason,omitempty"`
	Rule      string     `json:"rule,omitempty"`
}

// ValidAt reports whether the block still applies at now.
func (b KernelBlock) ValidAt(now time.Time) bool {
	return b.IP.IsValid() && b.IP.Is4() && now.Before(b.ExpiresAt)
}

// IPv4Key converts an IPv4 address into the network-order __u32 the XDP map
// uses as its key. IPv6 (and an invalid address) has no key: the XDP program is
// IPv4-only by design, and silently truncating an IPv6 address would block the
// wrong host.
func IPv4Key(ip netip.Addr) (uint32, bool) {
	if !ip.IsValid() || !ip.Is4() {
		return 0, false
	}
	raw := ip.As4()
	return binary.BigEndian.Uint32(raw[:]), true
}

// IPv4FromKey is the inverse of IPv4Key (for map dumps).
func IPv4FromKey(key uint32) netip.Addr {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], key)
	return netip.AddrFrom4(raw)
}

// KernelConfig mirrors the XDP config map. Rates are in milli-token units
// (1000 milli = one packet).
type KernelConfig struct {
	RatePerSec uint64        `json:"rate_per_sec"`
	Burst      uint64        `json:"burst"`
	TTL        time.Duration `json:"ttl_ns"`
	Enabled    bool          `json:"enabled"`
}

// DefaultKernelConfig is the conservative default: 1k packets/s per source,
// a 2k burst and a 15 minute block lifetime.
func DefaultKernelConfig() KernelConfig {
	return KernelConfig{RatePerSec: 1000, Burst: 2000, TTL: 15 * time.Minute, Enabled: true}
}

// Validate rejects a config the kernel program could not use.
func (c KernelConfig) Validate() error {
	if c.RatePerSec == 0 {
		return fmt.Errorf("shield kernel: rate must be positive")
	}
	if c.Burst == 0 {
		return fmt.Errorf("shield kernel: burst must be positive")
	}
	if c.TTL <= 0 {
		return fmt.Errorf("shield kernel: ttl must be positive")
	}
	return nil
}

// TokenBucket is the exact per-source bucket the XDP program keeps.
type TokenBucket struct {
	TokensMilli uint64
	LastNS      uint64
}

// Refill adds the tokens earned since LastNS, capped at burst.
func (b TokenBucket) Refill(rateMilliPerSec, burstMilli, nowNS uint64) TokenBucket {
	elapsed := nowNS - b.LastNS
	tokens := b.TokensMilli + elapsed*rateMilliPerSec/1_000_000_000
	if tokens > burstMilli {
		tokens = burstMilli
	}
	return TokenBucket{TokensMilli: tokens, LastNS: nowNS}
}

// Take refills, then spends cost when possible. It is the same formula as the
// C program (integer arithmetic only).
func (b TokenBucket) Take(nowNS, rateMilliPerSec, burstMilli, costMilli uint64) (TokenBucket, bool) {
	b = b.Refill(rateMilliPerSec, burstMilli, nowNS)
	if b.TokensMilli < costMilli {
		return b, false
	}
	b.TokensMilli -= costMilli
	return b, true
}

// Blocklist is the bounded, expiring mirror of the kernel blocklist.
type Blocklist struct {
	mu       sync.Mutex
	capacity int
	entries  map[netip.Addr]KernelBlock
	order    []netip.Addr // oldest first
}

// NewBlocklist returns a blocklist with the given LRU capacity (default 1024).
func NewBlocklist(capacity int) *Blocklist {
	if capacity <= 0 {
		capacity = 1024
	}
	return &Blocklist{capacity: capacity, entries: map[netip.Addr]KernelBlock{}}
}

// Block records or refreshes one entry, evicting the oldest when full.
func (b *Blocklist) Block(entry KernelBlock) error {
	if !entry.IP.Is4() {
		return fmt.Errorf("shield kernel: %s is not an IPv4 address", entry.IP)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.entries[entry.IP]; exists {
		b.removeOrdered(entry.IP)
	} else if len(b.entries) >= b.capacity {
		// Evict the oldest, which is exactly the kernel LRU's behavior.
		oldest := b.order[0]
		b.order = b.order[1:]
		delete(b.entries, oldest)
	}
	b.entries[entry.IP] = entry
	b.order = append(b.order, entry.IP)
	return nil
}

func (b *Blocklist) removeOrdered(ip netip.Addr) {
	for i, cur := range b.order {
		if cur == ip {
			b.order = append(b.order[:i], b.order[i+1:]...)
			return
		}
	}
}

// Expire drops every entry past its expiry and returns the released IPs (the
// kernel map deletes to mirror).
func (b *Blocklist) Expire(now time.Time) []netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	var expired []netip.Addr
	for ip, entry := range b.entries {
		if !entry.ValidAt(now) {
			expired = append(expired, ip)
			delete(b.entries, ip)
		}
	}
	if len(expired) > 0 {
		sort.Slice(expired, func(i, j int) bool { return expired[i].Less(expired[j]) })
		for _, ip := range expired {
			b.removeOrdered(ip)
		}
	}
	return expired
}

// Snapshot returns the live entries in deterministic (address) order.
func (b *Blocklist) Snapshot(now time.Time) []KernelBlock {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]KernelBlock, 0, len(b.entries))
	for _, entry := range b.entries {
		if entry.ValidAt(now) {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out
}

// Len is the number of entries (expired included until Expire runs).
func (b *Blocklist) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

// SyncPlan is the delta pushed to the kernel maps.
type SyncPlan struct {
	Add    []KernelBlock `json:"add,omitempty"`
	Delete []netip.Addr  `json:"delete,omitempty"`
}

// Empty reports whether there is nothing to push.
func (p SyncPlan) Empty() bool { return len(p.Add) == 0 && len(p.Delete) == 0 }

// PlanSync diffs the desired blocks (expired ones ignored) against the kernel's
// current keys. Both sides are deduplicated and sorted, so the plan is stable.
func PlanSync(desired []KernelBlock, current []netip.Addr, now time.Time) SyncPlan {
	want := map[netip.Addr]KernelBlock{}
	for _, entry := range desired {
		if entry.ValidAt(now) {
			want[entry.IP] = entry
		}
	}
	have := map[netip.Addr]bool{}
	for _, ip := range current {
		have[ip] = true
	}
	var plan SyncPlan
	for ip, entry := range want {
		if !have[ip] {
			plan.Add = append(plan.Add, entry)
		}
	}
	for ip := range have {
		if _, ok := want[ip]; !ok {
			plan.Delete = append(plan.Delete, ip)
		}
	}
	sort.Slice(plan.Add, func(i, j int) bool { return plan.Add[i].IP.Less(plan.Add[j].IP) })
	sort.Slice(plan.Delete, func(i, j int) bool { return plan.Delete[i].Less(plan.Delete[j]) })
	return plan
}

// KernelBlockFor derives a block from a shield ban. It returns false when the
// client is not a plain IPv4 address (the XDP program is IPv4-only).
func KernelBlockFor(client, rule string, ttl time.Duration, at time.Time) (KernelBlock, bool) {
	ip, err := netip.ParseAddr(client)
	if err != nil || !ip.Is4() {
		return KernelBlock{}, false
	}
	return KernelBlock{IP: ip, ExpiresAt: at.Add(ttl), Reason: "shield ban", Rule: rule}, true
}
