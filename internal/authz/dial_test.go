package authz

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDialControlRefusesRebindingToAMoreRestrictiveClass(t *testing.T) {
	// The gate approved a public target; the name resolved to metadata or to a
	// private address on the second lookup.
	control := DialControl(ClassPublic)
	for _, tc := range []struct {
		address string
		want    string
	}{
		{"169.254.169.254:80", "metadata"},
		{"10.0.0.1:443", "private"},
		{"169.254.1.1:80", "link-local"},
		{"100.100.100.200:80", "metadata"},
	} {
		err := control("tcp", tc.address, nil)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.address, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: connection allowed, want refusal", tc.address)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want it to name %q", tc.address, err, tc.want)
		}
	}

	// A public peer of the approved class is still allowed.
	if err := control("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("public peer refused: %v", err)
	}
	// A public target that rebinds to loopback is a downgrade too: reaching a
	// service that only listens on localhost is the other half of SSRF.
	if err := control("tcp", "127.0.0.1:8080", nil); err == nil {
		t.Error("loopback peer allowed for a public approval")
	}
	// A target the gate itself classified as loopback is approved as loopback
	// and keeps working.
	if err := DialControl(ClassLoopback)("tcp", "127.0.0.1:8080", nil); err != nil {
		t.Errorf("approved loopback peer refused: %v", err)
	}
}

func TestDialControlAllowsTheApprovedClass(t *testing.T) {
	if err := DialControl(ClassPrivate)("tcp", "10.1.2.3:443", nil); err != nil {
		t.Errorf("approved private peer refused: %v", err)
	}
	// An operator who explicitly authorized metadata keeps reaching it.
	if err := DialControl(ClassMetadata)("tcp", "169.254.169.254:80", nil); err != nil {
		t.Errorf("explicitly authorized metadata refused: %v", err)
	}
}

func TestDenyClassesRefusesTheNamedClassOnly(t *testing.T) {
	control := DenyClasses(ClassMetadata)
	if err := control("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata connection allowed")
	}
	for _, addr := range []string{"10.0.0.1:443", "127.0.0.1:80", "93.184.216.34:443"} {
		if err := control("tcp", addr, nil); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
}

func TestDialControlIgnoresAddressesItCannotJudge(t *testing.T) {
	control := DialControl(ClassPublic)
	if err := control("unix", "/tmp/socket", nil); err != nil {
		t.Errorf("non-network address refused: %v", err)
	}
	if err := control("tcp", "not-an-address", nil); err != nil {
		t.Errorf("unparseable address refused: %v", err)
	}
}

// TestCheckDialTargetRejectsARestrictedDestination is the CWE-290 proxy case:
// the socket hook will see the proxy, so the destination has to be classified
// before the request is sent. IP literals and names both go through the same
// hook, and one restricted answer among several is enough to fail closed.
func TestCheckDialTargetRejectsARestrictedDestination(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"169.254.169.254", "10.0.0.1", "localhost"} {
		if err := CheckDialTarget(ctx, host, "80", DialControl(ClassPublic)); err == nil {
			t.Errorf("%s: restricted destination passed a public approval", host)
		}
	}
	if err := CheckDialTarget(ctx, "169.254.169.254", "80", DialControl(ClassMetadata)); err != nil {
		t.Errorf("explicitly approved metadata destination refused: %v", err)
	}
	if err := CheckDialTarget(ctx, "localhost", "80", DialControl(ClassLoopback)); err != nil {
		t.Errorf("loopback destination refused under a loopback approval: %v", err)
	}
}

// TestCheckDialTargetFailsClosedOnResolutionProblems covers the fail-closed
// half: an unresolved or absent target must never be treated as safe.
func TestCheckDialTargetFailsClosedOnResolutionProblems(t *testing.T) {
	control := DialControl(ClassPublic)
	if err := CheckDialTarget(context.Background(), "sift-no-such-host.invalid", "80", control); err == nil {
		t.Error("unresolvable destination passed the check")
	}
	if err := CheckDialTarget(context.Background(), "", "80", control); err == nil {
		t.Error("empty host passed the check")
	}
	if err := CheckDialTarget(context.Background(), "example.com", "", control); err == nil {
		t.Error("empty port passed the check")
	}
	if err := CheckDialTarget(context.Background(), "169.254.169.254", "80", nil); err != nil {
		t.Errorf("nil control should be a no-op, got %v", err)
	}
}

// TestDialControlStopsTheConnectionBeforeItIsMade is the end-to-end proof: a
// real dialer with the hook installed never reaches the metadata address. It
// fails immediately at the hook instead of waiting for a network timeout, which
// is only possible if the check runs before the connect.
func TestDialControlStopsTheConnectionBeforeItIsMade(t *testing.T) {
	d := &net.Dialer{Timeout: 2 * time.Second, Control: DialControl(ClassPublic)}
	start := time.Now()
	conn, err := d.DialContext(context.Background(), "tcp", "169.254.169.254:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial to instance metadata succeeded")
	}
	if !strings.Contains(err.Error(), "authz: refusing to connect") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("refusal took %s — the hook did not run before the connect", elapsed)
	}
}

func TestApprovedPeersControl(t *testing.T) {
	approved := net.ParseIP("93.184.216.34")
	control := ApprovedPeersControl(approved)

	if err := control("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("approved peer refused: %v", err)
	}
	if err := control("tcp", "93.184.216.35:443", nil); err == nil {
		t.Fatal("unapproved public peer allowed")
	}
	if err := control("tcp", "169.254.169.254:80", nil); err == nil || !strings.Contains(err.Error(), "never approved") {
		t.Fatalf("metadata peer must be refused, got: %v", err)
	}
	if err := control("tcp", "127.0.0.1:80", nil); err == nil {
		t.Fatal("loopback peer outside approved set allowed")
	}
	if err := control("tcp", "not-an-address", nil); err == nil || !strings.Contains(err.Error(), "cannot determine") {
		t.Fatalf("unparseable peer must fail closed, got: %v", err)
	}
}

// TestDialGuardComposesWithTheClassCheck proves the air-gap hook runs before
// the class check and that its refusal wins, while a permissive guard leaves
// the historical behaviour untouched.
func TestDialGuardComposesWithTheClassCheck(t *testing.T) {
	control := DialControl(ClassPrivate)

	prev := SetDialGuard(func(network, address string) error {
		if strings.HasPrefix(address, "8.8.8.8") {
			return errDialGuardTest
		}
		return nil
	})
	t.Cleanup(func() { SetDialGuard(prev) })

	if err := control("tcp", "8.8.8.8:53", nil); err != errDialGuardTest {
		t.Fatalf("guard refusal = %v, want the guard error", err)
	}
	if err := control("tcp", "10.0.0.5:443", nil); err != nil {
		t.Fatalf("private address through the guard = %v", err)
	}
	// The class check still applies after the guard.
	if err := control("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata address allowed")
	}

	SetDialGuard(nil)
	if err := DialControl(ClassPublic)("tcp", "8.8.8.8:53", nil); err != nil {
		t.Fatalf("without a guard, public = %v", err)
	}
}

var errDialGuardTest = &dialGuardTestError{}

type dialGuardTestError struct{}

func (*dialGuardTestError) Error() string { return "test dial guard refusal" }
