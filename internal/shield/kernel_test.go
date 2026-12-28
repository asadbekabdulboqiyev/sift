package shield

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var kernelNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestIPv4KeyRoundTrip(t *testing.T) {
	ip := mustAddr(t, "203.0.113.9")
	key, ok := IPv4Key(ip)
	if !ok {
		t.Fatal("IPv4 rejected")
	}
	if got := IPv4FromKey(key); got != ip {
		t.Fatalf("round trip = %s, want %s", got, ip)
	}
	// The key is the network-order address: 203.0.113.9 == 0xcb007109.
	if key != 0xcb007109 {
		t.Fatalf("key = %#x", key)
	}
	for _, bad := range []string{"2001:db8::1", "::ffff:10.0.0.1", "not-an-ip"} {
		if addr, err := netip.ParseAddr(bad); err == nil {
			if _, ok := IPv4Key(addr); ok {
				t.Errorf("%s accepted", bad)
			}
		}
	}
	if _, ok := IPv4Key(netip.Addr{}); ok {
		t.Error("the zero address accepted")
	}
}

func TestTokenBucketMatchesTheKernelFormula(t *testing.T) {
	// Burst of 2 packets, 1 packet per second, one packet costs 1000 milli.
	const burstMilli = 2000
	const rateMilli = 1000
	b := TokenBucket{TokensMilli: burstMilli, LastNS: 0}

	b, ok := b.Take(0, rateMilli, burstMilli, 1000)
	if !ok || b.TokensMilli != 1000 {
		t.Fatalf("first take = %+v, %v", b, ok)
	}
	b, ok = b.Take(0, rateMilli, burstMilli, 1000)
	if !ok || b.TokensMilli != 0 {
		t.Fatalf("second take = %+v, %v", b, ok)
	}
	if _, ok = b.Take(0, rateMilli, burstMilli, 1000); ok {
		t.Fatal("an empty bucket allowed a packet")
	}
	// One second later exactly one token has been earned.
	oneSecond := uint64(time.Second)
	b = TokenBucket{TokensMilli: 0, LastNS: 0}
	b, ok = b.Take(oneSecond, rateMilli, burstMilli, 1000)
	if !ok || b.TokensMilli != 0 {
		t.Fatalf("refilled take = %+v, %v", b, ok)
	}
	// Refill is capped at the burst.
	if got := (TokenBucket{}).Refill(rateMilli, burstMilli, uint64(time.Hour)); got.TokensMilli != burstMilli {
		t.Fatalf("refill cap = %d, want %d", got.TokensMilli, burstMilli)
	}
}

func TestBlocklistLRUAndExpiry(t *testing.T) {
	list := NewBlocklist(2)
	a := mustAddr(t, "10.0.0.1")
	b := mustAddr(t, "10.0.0.2")
	c := mustAddr(t, "10.0.0.3")
	if err := list.Block(KernelBlock{IP: a, ExpiresAt: kernelNow.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := list.Block(KernelBlock{IP: b, ExpiresAt: kernelNow.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// Refreshing a makes b the oldest.
	if err := list.Block(KernelBlock{IP: a, ExpiresAt: kernelNow.Add(2 * time.Minute), Reason: "refresh"}); err != nil {
		t.Fatal(err)
	}
	if err := list.Block(KernelBlock{IP: c, ExpiresAt: kernelNow.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := list.entries[b]; ok {
		t.Fatalf("the LRU did not evict %s: %v", b, list.entries)
	}
	if list.Len() != 2 {
		t.Fatalf("len = %d", list.Len())
	}
	if err := list.Block(KernelBlock{IP: mustAddr(t, "2001:db8::1")}); err == nil {
		t.Fatal("IPv6 accepted")
	}

	// Expiry releases the addresses in sorted order.
	expired := list.Expire(kernelNow.Add(3 * time.Minute))
	if len(expired) != 2 || expired[0] != a || expired[1] != c {
		t.Fatalf("expired = %v", expired)
	}
	if list.Len() != 0 {
		t.Fatalf("entries survived: %v", list.entries)
	}
}

func TestBlocklistSnapshotIsSorted(t *testing.T) {
	list := NewBlocklist(10)
	for _, ip := range []string{"10.0.0.3", "10.0.0.1", "10.0.0.2"} {
		if err := list.Block(KernelBlock{IP: mustAddr(t, ip), ExpiresAt: kernelNow.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	snap := list.Snapshot(kernelNow)
	for i := 1; i < len(snap); i++ {
		if snap[i-1].IP.String() > snap[i].IP.String() {
			t.Fatalf("snapshot is not sorted: %v", snap)
		}
	}
}

func TestPlanSync(t *testing.T) {
	keep := mustAddr(t, "10.0.0.1")
	gone := mustAddr(t, "10.0.0.2")
	fresh := mustAddr(t, "10.0.0.3")
	expired := mustAddr(t, "10.0.0.4")
	desired := []KernelBlock{
		{IP: keep, ExpiresAt: kernelNow.Add(time.Minute)},
		{IP: fresh, ExpiresAt: kernelNow.Add(time.Minute)},
		{IP: expired, ExpiresAt: kernelNow.Add(-time.Minute)}, // already dead
	}
	plan := PlanSync(desired, []netip.Addr{keep, gone}, kernelNow)
	if len(plan.Add) != 1 || plan.Add[0].IP != fresh {
		t.Fatalf("adds = %v", plan.Add)
	}
	if len(plan.Delete) != 1 || plan.Delete[0] != gone {
		t.Fatalf("deletes = %v", plan.Delete)
	}
	if plan.Empty() {
		t.Fatal("a non-empty plan reported empty")
	}
	// Deterministic and idempotent once applied.
	plan2 := PlanSync(desired, []netip.Addr{keep, fresh}, kernelNow)
	if len(plan2.Add) != 0 || len(plan2.Delete) != 0 {
		t.Fatalf("second plan = %+v", plan2)
	}
	if !(SyncPlan{}).Empty() {
		t.Fatal("the zero plan is not empty")
	}
}

func TestKernelBlockFor(t *testing.T) {
	block, ok := KernelBlockFor("203.0.113.9", "sqli", time.Minute, kernelNow)
	if !ok || block.IP.String() != "203.0.113.9" || !block.ExpiresAt.Equal(kernelNow.Add(time.Minute)) || block.Rule != "sqli" {
		t.Fatalf("block = %+v, %v", block, ok)
	}
	if block.ValidAt(kernelNow.Add(2 * time.Minute)) {
		t.Fatal("an expired block is still valid")
	}
	for _, bad := range []string{"", "2001:db8::1", "bank.example", "not-an-ip"} {
		if _, ok := KernelBlockFor(bad, "sqli", time.Minute, kernelNow); ok {
			t.Errorf("%q produced a kernel block", bad)
		}
	}
}

func TestKernelConfig(t *testing.T) {
	cfg := DefaultKernelConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config: %v", err)
	}
	for name, bad := range map[string]KernelConfig{
		"no rate":  {Burst: 1, TTL: time.Minute},
		"no burst": {RatePerSec: 1, TTL: time.Minute},
		"no ttl":   {RatePerSec: 1, Burst: 1},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKernelFallback(t *testing.T) {
	a := NewKernelAttacher(KernelOptions{Interface: "lo", Config: DefaultKernelConfig()})
	if !strings.Contains(a.Status(), "XDP: FALLBACK") {
		t.Fatalf("status = %q", a.Status())
	}
	if err := a.Sync([]KernelBlock{{IP: mustAddr(t, "10.0.0.1")}}); err != nil {
		t.Fatalf("the fallback must be a no-op, got %v", err)
	}
	if _, err := a.Stats(); err == nil {
		t.Fatal("the fallback reported stats")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBanSinkReceivesKernelBlocks(t *testing.T) {
	var got []KernelBlock
	g := &Gateway{banTTL: time.Minute, kernelSink: func(b KernelBlock) { got = append(got, b) }}
	g.dispatchBan("203.0.113.9", "sqli", "receipt-1")
	if len(got) != 1 || got[0].IP.String() != "203.0.113.9" || got[0].Rule != "sqli" {
		t.Fatalf("sink got %+v", got)
	}
	// A hostname ban stays in userspace: the XDP key is an IPv4 address.
	g.dispatchBan("bank.example", "cors", "receipt-2")
	if len(got) != 1 {
		t.Fatalf("a non-IP ban reached the kernel sink: %+v", got)
	}
	// No sink configured is fine.
	(&Gateway{banTTL: time.Minute}).dispatchBan("203.0.113.10", "sqli", "")
}
