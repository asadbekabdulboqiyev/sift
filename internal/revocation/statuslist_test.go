package revocation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestStatusListSignVerifyAndMembership(t *testing.T) {
	kp := testKey(t)
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	l, err := SignStatusList(kp, []string{"ss-cert-b", "ss-cert-a", "ss-cert-a", " "}, at)
	if err != nil {
		t.Fatalf("SignStatusList: %v", err)
	}
	if got := strings.Join(l.Revoked, ","); got != "ss-cert-a,ss-cert-b" {
		t.Fatalf("revoked = %q, want sorted and unique", got)
	}
	if err := l.VerifySignature(); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if !l.IsRevoked("ss-cert-a") || l.IsRevoked("ss-cert-c") || l.IsRevoked("") {
		t.Fatalf("membership wrong: %v", l.Revoked)
	}
	if ts, err := l.IssuedAtTime(); err != nil || !ts.Equal(at) {
		t.Fatalf("IssuedAtTime = %v, %v", ts, err)
	}

	// Round trip through the wire form.
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStatusList(raw)
	if err != nil {
		t.Fatalf("ParseStatusList: %v", err)
	}
	if err := parsed.VerifySignature(); err != nil {
		t.Fatalf("round-tripped list does not verify: %v", err)
	}

	// Every signed field is bound: editing one breaks the signature.
	for name, edit := range map[string]func(*StatusList){
		"issuer_key": func(x *StatusList) { x.IssuerKey = strings.Repeat("ab", 32) },
		"issued_at":  func(x *StatusList) { x.IssuedAt = "2020-01-01T00:00:00Z" },
		"revoked":    func(x *StatusList) { x.Revoked = append(x.Revoked, "ss-cert-z") },
		"signature":  func(x *StatusList) { x.Signature = strings.Repeat("00", 64) },
	} {
		bad := l
		bad.Revoked = append([]string(nil), l.Revoked...)
		edit(&bad)
		if err := bad.VerifySignature(); err == nil {
			t.Errorf("an edited %s was accepted", name)
		}
	}

	// A list signed by another key does not speak for this issuer: its own
	// signature verifies, but the key it names is not this one.
	other, err := SignStatusList(testKey(t), []string{"ss-cert-a"}, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.VerifySignature(); err != nil {
		t.Fatalf("other issuer's own list must verify: %v", err)
	}
	if other.IssuerKey == l.IssuerKey {
		t.Fatal("two different keys reported the same issuer key")
	}
}

func TestParseStatusListRejectsNonCanonical(t *testing.T) {
	kp := testKey(t)
	l, err := SignStatusList(kp, []string{"b", "a"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*StatusList){
		"unsorted":      func(x *StatusList) { x.Revoked = []string{"b", "a"} },
		"duplicate":     func(x *StatusList) { x.Revoked = []string{"a", "a"} },
		"empty id":      func(x *StatusList) { x.Revoked = []string{""} },
		"bad version":   func(x *StatusList) { x.Version = "sift-status/v0" },
		"bad issued_at": func(x *StatusList) { x.IssuedAt = "yesterday" },
	} {
		bad := l
		edit(&bad)
		raw, _ := json.Marshal(bad)
		if _, err := ParseStatusList(raw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
