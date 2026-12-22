package guard

// battery_test.go - pins two air-gap surfaces the existing tests leave open:
// the DNS resolver hook and the shared-latch backend switch.

import (
	"context"
	"errors"
	"testing"
)

// TestResolverRefusesPublicDNSInAirGap: in air-gap mode the resolver's own
// dial is guarded, so a public DNS server is unreachable while a loopback one
// is still allowed.
func TestResolverRefusesPublicDNSInAirGap(t *testing.T) {
	SetEnabled(true)
	t.Cleanup(func() { SetEnabled(false) })

	r := Resolver()
	if r.Dial == nil {
		t.Fatal("Resolver has no Dial hook")
	}
	if _, err := r.Dial(context.Background(), "udp", "8.8.8.8:53"); !errors.Is(err, ErrBlocked) {
		t.Errorf("public DNS dial = %v, want ErrBlocked", err)
	}
	if _, err := r.Dial(context.Background(), "udp", "127.0.0.1:53"); errors.Is(err, ErrBlocked) {
		t.Errorf("loopback DNS dial was blocked: %v", err)
	}
}

// TestLatchSyncEnabledFollowsTheBackend: the sync loop is enabled exactly when
// a shared latch backend is installed.
func TestLatchSyncEnabledFollowsTheBackend(t *testing.T) {
	SetLatchBackend(nil)
	t.Cleanup(func() { SetLatchBackend(nil) })
	if LatchSyncEnabled() {
		t.Error("no backend installed but sync reports enabled")
	}

	SetLatchBackend(fakeLatchBackend{})
	if !LatchSyncEnabled() {
		t.Error("an installed backend is not reported")
	}

	SetLatchBackend(nil)
	if LatchSyncEnabled() {
		t.Error("a removed backend is still reported")
	}
}

// fakeLatchBackend is an in-memory LatchBackend.
type fakeLatchBackend struct{}

func (fakeLatchBackend) LoadLatch(context.Context) (bool, string, error) { return false, "", nil }
func (fakeLatchBackend) SaveLatch(context.Context, bool, string) error   { return nil }
