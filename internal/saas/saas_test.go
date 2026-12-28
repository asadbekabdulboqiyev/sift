package saas

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func newTestStore(t *testing.T) *MemStore {
	t.Helper()
	s := NewMemStore()
	s.Now = func() time.Time { return testNow }
	ctx := context.Background()
	if _, err := s.Tenants().Create(ctx, Tenant{ID: "t-free", Name: "Free Bank", Slug: "free-bank", Plan: PlanFree}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Tenants().Create(ctx, Tenant{ID: "t-pro", Name: "Pro Bank", Slug: "pro-bank", Plan: PlanPro}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMemTenants(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	tenants := s.Tenants()

	got, err := tenants.Get(ctx, "t-free")
	if err != nil || got.Plan != PlanFree || got.Status != "active" || got.CreatedAt.IsZero() {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := tenants.Create(ctx, Tenant{ID: "t-free", Name: "dup", Slug: "dup"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate id = %v, want ErrConflict", err)
	}
	if _, err := tenants.Create(ctx, Tenant{ID: "t3", Name: "x", Slug: "free-bank"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate slug = %v, want ErrConflict", err)
	}
	if _, err := tenants.Create(ctx, Tenant{ID: "t4", Name: "x", Slug: "x", Plan: "platinum"}); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("invalid plan = %v, want ErrInvalidPlan", err)
	}
	if err := tenants.SetPlan(ctx, "t-free", PlanEnterprise); err != nil {
		t.Fatal(err)
	}
	if got, _ := tenants.Get(ctx, "t-free"); got.Plan != PlanEnterprise {
		t.Fatalf("plan = %s", got.Plan)
	}
	if err := tenants.SetPlan(ctx, "missing", PlanPro); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tenant = %v", err)
	}
	if err := tenants.SetPlan(ctx, "t-pro", "platinum"); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("invalid SetPlan = %v", err)
	}
	list, err := tenants.List(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "t-free" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if _, err := tenants.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get = %v", err)
	}
}

func TestAPIKeysAreStoredHashed(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	keys := s.APIKeys()

	plaintext, prefix, hash, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plaintext, APIKeyPrefix) || !strings.HasPrefix(plaintext, prefix) {
		t.Fatalf("plaintext=%q prefix=%q", plaintext, prefix)
	}
	if hash == plaintext || hash != HashAPIKey(plaintext) || strings.Contains(hash, plaintext) {
		t.Fatal("the key is not stored as a one-way hash")
	}
	if len(hash) != 64 {
		t.Fatalf("hash = %d chars", len(hash))
	}
	second, _, _, _ := NewAPIKey()
	if second == plaintext {
		t.Fatal("two generated keys are equal")
	}

	k, err := keys.Create(ctx, APIKey{ID: "k1", TenantID: "t-free", UserID: "u1", Name: "ci", Prefix: prefix, Hash: hash})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if k.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not set")
	}
	if _, err := keys.Create(ctx, APIKey{ID: "k2", TenantID: "t-free", UserID: "u1", Hash: hash}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate hash = %v, want ErrConflict", err)
	}
	if _, err := keys.Create(ctx, APIKey{ID: "k3", TenantID: "missing", UserID: "u1", Hash: "aa"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tenant = %v", err)
	}

	got, err := keys.Authenticate(ctx, plaintext, testNow)
	if err != nil || got.ID != "k1" || got.LastUsedAt == nil {
		t.Fatalf("Authenticate = %+v, %v", got, err)
	}
	if _, err := keys.Authenticate(ctx, "sift_wrong", testNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong key = %v", err)
	}

	// Revoked and expired keys are rejected even with the right secret.
	if err := keys.Revoke(ctx, "t-free", "k1", testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Authenticate(ctx, plaintext, testNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked key = %v", err)
	}
	if err := keys.Revoke(ctx, "t-pro", "k1", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant revoke = %v", err)
	}
	past := testNow.Add(-time.Hour)
	expiredPlain, _, expiredHash, _ := NewAPIKey()
	if _, err := keys.Create(ctx, APIKey{ID: "k-exp", TenantID: "t-free", UserID: "u1", Hash: expiredHash, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Authenticate(ctx, expiredPlain, testNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired key = %v", err)
	}
	list, err := keys.ListByTenant(ctx, "t-free")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListByTenant = %d keys, %v", len(list), err)
	}
	if _, err := keys.ListByTenant(ctx, ""); !errors.Is(err, ErrTenantRequired) {
		t.Fatalf("empty tenant = %v", err)
	}
}

func TestUsageCounters(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	usage := s.Usage()

	got, err := usage.Get(ctx, "t-free", "2026-12")
	if err != nil || got.PassiveScans != 0 || got.Period != "2026-12" {
		t.Fatalf("empty Get = %+v, %v", got, err)
	}
	if _, err := usage.Increment(ctx, "t-free", "2026-12", UsagePassiveScans, 2); err != nil {
		t.Fatal(err)
	}
	got, err = usage.Increment(ctx, "t-free", "2026-12", UsagePassiveScans, 1)
	if err != nil || got.PassiveScans != 3 {
		t.Fatalf("Increment = %+v, %v", got, err)
	}
	got, _ = usage.Increment(ctx, "t-free", "2026-12", UsageActiveAudits, 4)
	if got.ActiveAudits != 4 {
		t.Fatalf("active = %d", got.ActiveAudits)
	}
	if _, err := usage.Increment(ctx, "t-free", "2026-12", "admin", 1); err == nil {
		t.Fatal("an unknown field was accepted")
	}
	if _, err := usage.Increment(ctx, "t-free", "2026-12", UsageRequests, -1); err == nil {
		t.Fatal("a negative increment was accepted")
	}
	// Periods are independent.
	other, _ := usage.Get(ctx, "t-free", "2027-01")
	if other.PassiveScans != 0 {
		t.Fatalf("next period = %+v", other)
	}
	if Period(testNow) != "2026-12" {
		t.Fatalf("Period = %s", Period(testNow))
	}
}

func TestDomains(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	domains := s.Domains()

	d := VerifiedDomain{TenantID: "t-free", Domain: "bank.uz", Token: "sift1-abc", Method: "dns-txt"}
	if err := domains.Upsert(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := domains.Get(ctx, "bank.uz")
	if err != nil || got.VerifiedAt != nil || got.CreatedAt.IsZero() {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	// Another tenant cannot claim the same domain.
	if err := domains.Upsert(ctx, VerifiedDomain{TenantID: "t-pro", Domain: "bank.uz", Token: "x"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-tenant claim = %v, want ErrConflict", err)
	}
	// Re-upserting for the owner keeps the creation time.
	if err := domains.Upsert(ctx, VerifiedDomain{TenantID: "t-free", Domain: "bank.uz", Token: "sift1-def"}); err != nil {
		t.Fatal(err)
	}
	got, _ = domains.Get(ctx, "bank.uz")
	if got.Token != "sift1-def" || !got.CreatedAt.Equal(testNow) {
		t.Fatalf("re-upsert = %+v", got)
	}
	if err := domains.MarkVerified(ctx, "t-free", "bank.uz", testNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := domains.Get(ctx, "bank.uz"); !got.Verified() {
		t.Fatal("not verified")
	}
	if err := domains.MarkVerified(ctx, "t-pro", "bank.uz", testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant verify = %v", err)
	}
	if err := domains.Upsert(ctx, VerifiedDomain{TenantID: "t-free", Domain: "pay.uz", Token: "x"}); err != nil {
		t.Fatal(err)
	}
	list, err := domains.ListByTenant(ctx, "t-free")
	if err != nil || len(list) != 2 || list[0].Domain != "bank.uz" {
		t.Fatalf("ListByTenant = %+v, %v", list, err)
	}
	if _, err := domains.Get(ctx, "missing.uz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
}

func TestPlanLimitsTable(t *testing.T) {
	cases := []struct {
		tier    PlanTier
		passive int
		active  int
		rps     int
	}{
		{PlanFree, 3, 0, 50},
		{PlanPro, Unlimited, 20, 25_000},
		{PlanScale, Unlimited, Unlimited, 150_000},
		{PlanEnterprise, Unlimited, Unlimited, 500_000},
	}
	for _, tc := range cases {
		got := LimitsFor(tc.tier)
		if got.PassiveScansPerMonth != tc.passive || got.ActiveAuditsPerMonth != tc.active || got.MaxRPS != tc.rps {
			t.Errorf("%s = %+v", tc.tier, got)
		}
	}
	if got := LimitsFor("platinum"); got.Tier != PlanFree {
		t.Fatalf("an unknown plan got %+v, want free limits", got)
	}
	if !strings.Contains(LimitSummary(LimitsFor(PlanFree)), "50 RPS") {
		t.Fatal("summary is missing the rate")
	}
}

func TestQuotaEnforcer(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	e := NewQuotaEnforcer(s)
	e.Now = func() time.Time { return testNow }

	// The free plan allows three passive scans a month.
	for i := 0; i < 3; i++ {
		dec, err := e.Reserve(ctx, "t-free", QuotaRequest{Kind: OpPassive, RPS: 10})
		if err != nil || !dec.Allowed {
			t.Fatalf("passive %d: %+v, %v", i, dec, err)
		}
	}
	dec, err := e.Check(ctx, "t-free", QuotaRequest{Kind: OpPassive})
	if err != nil || dec.Allowed || !strings.Contains(dec.Reason, "3 passive") {
		t.Fatalf("fourth passive = %+v, %v", dec, err)
	}
	// Free has no active audits.
	if dec, _ := e.Check(ctx, "t-free", QuotaRequest{Kind: OpActive}); dec.Allowed {
		t.Fatalf("free active audit allowed: %+v", dec)
	}
	// Rate ceiling, on a tenant whose monthly counter is untouched (the rate
	// rule must be visible independently of the scan count).
	if _, err := s.Tenants().Create(ctx, Tenant{ID: "t-rate", Name: "Rate Bank", Slug: "rate-bank", Plan: PlanFree}); err != nil {
		t.Fatal(err)
	}
	if dec, _ := e.Check(ctx, "t-rate", QuotaRequest{Kind: OpPassive, RPS: 51}); dec.Allowed {
		t.Fatalf("51 RPS allowed on free: %+v", dec)
	}
	if dec, _ := e.Check(ctx, "t-rate", QuotaRequest{Kind: OpPassive, RPS: 50}); !dec.Allowed {
		t.Fatalf("50 RPS denied on free: %+v", dec)
	}
	// Pro: twenty active audits, 25k RPS.
	for i := 0; i < 20; i++ {
		if dec, _ := e.Reserve(ctx, "t-pro", QuotaRequest{Kind: OpActive}); !dec.Allowed {
			t.Fatalf("pro active %d denied", i)
		}
	}
	if dec, _ := e.Check(ctx, "t-pro", QuotaRequest{Kind: OpActive}); dec.Allowed {
		t.Fatal("the 21st pro active audit was allowed")
	}
	if dec, _ := e.Check(ctx, "t-pro", QuotaRequest{Kind: OpActive, RPS: 25_001}); dec.Allowed || dec.Limits.Tier != PlanPro {
		t.Fatalf("25,001 RPS on pro = %+v", dec)
	}
	// Scale is unlimited but still rate-capped.
	if err := s.Tenants().SetPlan(ctx, "t-pro", PlanScale); err != nil {
		t.Fatal(err)
	}
	if dec, _ := e.Check(ctx, "t-pro", QuotaRequest{Kind: OpActive, RPS: 150_000}); !dec.Allowed {
		t.Fatalf("scale 150k RPS denied: %+v", dec)
	}
	if dec, _ := e.Check(ctx, "t-pro", QuotaRequest{Kind: OpActive, RPS: 150_001}); dec.Allowed {
		t.Fatalf("scale above the rate ceiling allowed: %+v", dec)
	}
	// Unknown tenants and kinds are errors, not silent allowances.
	if _, err := e.Check(ctx, "missing", QuotaRequest{Kind: OpPassive}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tenant = %v", err)
	}
	if _, err := e.Check(ctx, "t-free", QuotaRequest{Kind: "sideways"}); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

// verifiedDomain registers and verifies a domain for a tenant.
func verifiedDomain(t *testing.T, s *MemStore, tenant, domain string) {
	t.Helper()
	ctx := context.Background()
	if err := s.Domains().Upsert(ctx, VerifiedDomain{TenantID: tenant, Domain: domain, Token: "sift1-x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Domains().MarkVerified(ctx, tenant, domain, testNow); err != nil {
		t.Fatal(err)
	}
}

func TestAccessGateDomainRules(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	e := NewQuotaEnforcer(s)
	e.Now = func() time.Time { return testNow }
	gate := &AccessGate{SaaS: true, Secret: "s3cret", Domains: s.Domains(), Quota: e}

	const domain = "bank.uz"
	token := Token("t-pro", domain, "s3cret")
	proof := DomainProof{TXTRecords: []string{"v=spf1 -all", `"` + TXTRecord(token) + `"`}}

	// Intrusive without a proof is denied with the publication instructions.
	dec, err := gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allowed || !dec.DomainRequired || dec.DomainVerified || !strings.Contains(dec.Reason, "not proven") {
		t.Fatalf("unproven intrusive = %+v", dec)
	}

	// The proof is cryptographically right but the domain is not registered.
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive, Proof: proof})
	if dec.Allowed || !strings.Contains(dec.Reason, "not registered") {
		t.Fatalf("unregistered domain = %+v", dec)
	}

	// Registered but not verified.
	if err := s.Domains().Upsert(ctx, VerifiedDomain{TenantID: "t-pro", Domain: domain, Token: "sift1-x"}); err != nil {
		t.Fatal(err)
	}
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive, Proof: proof})
	if dec.Allowed || !strings.Contains(dec.Reason, "never verified") {
		t.Fatalf("unverified domain = %+v", dec)
	}

	verifiedDomain(t, s, "t-pro", domain)
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive, Proof: proof})
	if !dec.Allowed || !dec.DomainVerified {
		t.Fatalf("verified intrusive = %+v", dec)
	}

	// The /.well-known form is equivalent.
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive,
		Proof: DomainProof{WellKnown: []byte(token + "\n")}})
	if !dec.Allowed {
		t.Fatalf("well-known proof = %+v", dec)
	}

	// A token derived for another tenant does not prove this one.
	foreign := DomainProof{TXTRecords: []string{TXTRecord(Token("t-free", domain, "s3cret"))}}
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Domain: domain, Kind: OpIntrusive, Proof: foreign})
	if dec.Allowed || !strings.Contains(dec.Reason, "not proven") {
		t.Fatalf("foreign token = %+v", dec)
	}
}

func TestAccessGateActiveLoadThreshold(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	e := NewQuotaEnforcer(s)
	e.Now = func() time.Time { return testNow }
	gate := &AccessGate{SaaS: true, Secret: "s3cret", Domains: s.Domains(), Quota: e}

	// At or below 50 RPS active load needs no domain.
	for _, rps := range []int{10, ActiveLoadRPSThreshold} {
		dec, err := gate.Check(ctx, AccessRequest{TenantID: "t-pro", Kind: OpActive, RPS: rps})
		if err != nil || !dec.Allowed || dec.DomainRequired {
			t.Fatalf("%d RPS = %+v, %v", rps, dec, err)
		}
	}
	// Above it, a domain is required.
	dec, _ := gate.Check(ctx, AccessRequest{TenantID: "t-pro", Kind: OpActive, RPS: ActiveLoadRPSThreshold + 1})
	if dec.Allowed || !dec.DomainRequired {
		t.Fatalf("51 RPS = %+v", dec)
	}
	// Intrusive always needs one, even at 1 RPS.
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Kind: OpIntrusive, RPS: 1})
	if dec.Allowed || !dec.DomainRequired {
		t.Fatalf("intrusive = %+v", dec)
	}
	// Outside SaaS mode the domain rule is off.
	gate.SaaS = false
	dec, _ = gate.Check(ctx, AccessRequest{TenantID: "t-pro", Kind: OpIntrusive, RPS: 1})
	if !dec.Allowed || dec.DomainRequired {
		t.Fatalf("non-SaaS intrusive = %+v", dec)
	}
}

func TestAccessGateQuotaAndReserve(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	e := NewQuotaEnforcer(s)
	e.Now = func() time.Time { return testNow }
	gate := &AccessGate{Quota: e}

	dec, err := gate.Reserve(ctx, AccessRequest{TenantID: "t-free", Kind: OpPassive})
	if err != nil || !dec.Allowed || dec.Quota.Usage.PassiveScans != 1 {
		t.Fatalf("reserve = %+v, %v", dec, err)
	}
	// A denied job consumes nothing.
	for i := 0; i < 2; i++ {
		if dec, _ = gate.Reserve(ctx, AccessRequest{TenantID: "t-free", Kind: OpPassive}); !dec.Allowed {
			t.Fatalf("reserve %d = %+v", i, dec)
		}
	}
	before, _ := s.Usage().Get(ctx, "t-free", Period(testNow))
	dec, _ = gate.Reserve(ctx, AccessRequest{TenantID: "t-free", Kind: OpPassive})
	if dec.Allowed {
		t.Fatal("a fourth passive scan was reserved")
	}
	after, _ := s.Usage().Get(ctx, "t-free", Period(testNow))
	if after.PassiveScans != before.PassiveScans {
		t.Fatalf("a denied reservation incremented: %d -> %d", before.PassiveScans, after.PassiveScans)
	}
}

func TestAccessGateWithoutQuotaFailsClosed(t *testing.T) {
	gate := &AccessGate{}
	if _, err := gate.Check(context.Background(), AccessRequest{TenantID: "t"}); err == nil {
		t.Fatal("a gate with no enforcer accepted a request")
	}
}

func TestParsePlanAndKind(t *testing.T) {
	for _, p := range []PlanTier{PlanFree, PlanPro, PlanScale, PlanEnterprise} {
		if got, ok := ParsePlanTier(string(p)); !ok || got != p {
			t.Errorf("ParsePlanTier(%q) = %q,%v", p, got, ok)
		}
	}
	if _, ok := ParsePlanTier("platinum"); ok {
		t.Error("platinum accepted")
	}
	for _, k := range []OperationKind{OpPassive, OpActive, OpIntrusive} {
		if got, ok := ParseOperationKind(string(k)); !ok || got != k {
			t.Errorf("ParseOperationKind(%q) = %q,%v", k, got, ok)
		}
	}
	if _, ok := ParseOperationKind("drive-by"); ok {
		t.Error("drive-by accepted")
	}
}
