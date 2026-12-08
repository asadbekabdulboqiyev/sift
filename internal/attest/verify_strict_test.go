package attest

import "testing"

// TestVerifyStrictRejectsWithoutAnchor pins the fail-closed contract:
// with no trust store at all, strict verification must refuse a perfectly
// self-consistent bundle — that is precisely the forger's product.
func TestVerifyStrictRejectsWithoutAnchor(t *testing.T) {
	b, samples, _ := newFixture(t, false)

	res := VerifyStrict(b, samples, nil)
	if res.Valid {
		t.Fatal("VerifyStrict with nil store accepted a bundle; want fail-closed rejection")
	}
	if res.IssuerTrust != IssuerUnpinned {
		t.Fatalf("IssuerTrust = %q, want %q", res.IssuerTrust, IssuerUnpinned)
	}
}

// TestVerifyStrictAcceptsPinnedIssuer is the control: the same bundle
// passes once its issuer is pinned.
func TestVerifyStrictAcceptsPinnedIssuer(t *testing.T) {
	b, samples, coord := newFixture(t, false)

	store := NewTrustStore()
	if err := store.Add(coord.Public, "TechCorp"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	res := VerifyStrict(b, samples, store)
	if !res.Valid {
		t.Fatalf("VerifyStrict rejected a pinned-issuer bundle: %v", res.ErrorLines())
	}
	if !res.IssuerTrust.Trusted() {
		t.Fatalf("IssuerTrust = %q, want trusted", res.IssuerTrust)
	}
}

// TestVerifyStrictRejectsForeignIssuer: a store pinning a *different* key
// must reject (signed-and-consistent is not enough).
func TestVerifyStrictRejectsForeignIssuer(t *testing.T) {
	b, samples, _ := newFixture(t, false)

	store := NewTrustStore()
	if err := store.Add(mustKey(t).Public, "SomeoneElse"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	res := VerifyStrict(b, samples, store)
	if res.Valid {
		t.Fatal("VerifyStrict accepted a bundle from an unpinned issuer")
	}
	if res.IssuerTrust != IssuerUntrusted {
		t.Fatalf("IssuerTrust = %q, want %q", res.IssuerTrust, IssuerUntrusted)
	}
}
