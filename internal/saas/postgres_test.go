package saas

// postgres_test.go - the PostgreSQL backend against a real database.
//
// It uses SIFT_TEST_PG_DSN when set, otherwise the local socket DSN the other
// PostgreSQL tests use, and skips when no database is reachable. The schema is
// applied from migrations/003_saas_tenancy.up.sql; the test tenant is deleted
// afterwards (every child table cascades).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultTestDSN = "postgres:///postgres?host=/tmp"

func testDSN() string {
	if dsn := os.Getenv("SIFT_TEST_PG_DSN"); dsn != "" {
		return dsn
	}
	return defaultTestDSN
}

func newTestPG(t *testing.T) (*PGStore, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, testDSN())
	if err != nil {
		t.Skipf("postgres: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skipf("postgres unreachable at %q: %v", testDSN(), err)
	}
	t.Cleanup(pool.Close)
	for _, name := range []string{"003_saas_tenancy.up.sql", "004_billing_badges.up.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatalf("read migration %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	store, err := NewPGStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantID := "t-saas-" + suffix
	userID := "u-saas-" + suffix
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DELETE FROM tenants WHERE id = $1`, tenantID)
		_, _ = pool.Exec(cctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	return store, tenantID, userID
}

func TestPostgresTenancy(t *testing.T) {
	ctx := context.Background()
	s, tenantID, userID := newTestPG(t)
	now := time.Now().UTC().Truncate(time.Millisecond)

	tenant, err := s.Tenants().Create(ctx, Tenant{ID: tenantID, Name: "SaaS Bank", Slug: "saas-" + tenantID, Plan: PlanPro})
	if err != nil {
		t.Fatalf("Create tenant: %v", err)
	}
	if tenant.Plan != PlanPro || tenant.Status != "active" {
		t.Fatalf("tenant = %+v", tenant)
	}
	if _, err := s.Tenants().Create(ctx, Tenant{ID: tenantID, Name: "dup", Slug: "dup"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate tenant = %v, want ErrConflict", err)
	}
	if err := s.Tenants().SetPlan(ctx, tenantID, PlanScale); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Tenants().Get(ctx, tenantID); got.Plan != PlanScale {
		t.Fatalf("plan = %s", got.Plan)
	}
	if err := s.Tenants().SetPlan(ctx, "missing-"+tenantID, PlanPro); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing SetPlan = %v", err)
	}

	// The api_keys table has a user FK, so the test creates one first.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO users (id, tenant_id, email, name) VALUES ($1, $2, $3, 'tester')`,
		userID, tenantID, userID+"@example.test"); err != nil {
		t.Fatalf("create user: %v", err)
	}
	plaintext, prefix, hash, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.APIKeys().Create(ctx, APIKey{ID: "k-" + tenantID, TenantID: tenantID, UserID: userID, Name: "ci", Prefix: prefix, Hash: hash})
	if err != nil {
		t.Fatalf("Create key: %v", err)
	}
	if key.Hash != hash {
		t.Fatalf("stored hash = %q", key.Hash)
	}
	got, err := s.APIKeys().Authenticate(ctx, plaintext, now)
	if err != nil || got.ID != key.ID || got.LastUsedAt == nil {
		t.Fatalf("Authenticate = %+v, %v", got, err)
	}
	if _, err := s.APIKeys().Authenticate(ctx, "sift_wrong", now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong key = %v", err)
	}
	if err := s.APIKeys().Revoke(ctx, tenantID, key.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIKeys().Authenticate(ctx, plaintext, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked key = %v", err)
	}

	// Usage counters accumulate per period.
	period := Period(now)
	if _, err := s.Usage().Increment(ctx, tenantID, period, UsagePassiveScans, 2); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Usage().Increment(ctx, tenantID, period, UsagePassiveScans, 3); err != nil || c.PassiveScans != 5 {
		t.Fatalf("Increment = %+v, %v", c, err)
	}
	if c, err := s.Usage().Get(ctx, tenantID, "1999-01"); err != nil || c.PassiveScans != 0 {
		t.Fatalf("empty period = %+v, %v", c, err)
	}

	// Domains are unique across tenants and verified in place.
	domain := "saas-" + tenantID + ".example"
	if err := s.Domains().Upsert(ctx, VerifiedDomain{TenantID: tenantID, Domain: domain, Token: "sift1-a"}); err != nil {
		t.Fatal(err)
	}
	if d, err := s.Domains().Get(ctx, domain); err != nil || d.Verified() {
		t.Fatalf("Get domain = %+v, %v", d, err)
	}
	if err := s.Domains().MarkVerified(ctx, tenantID, domain, now); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Domains().Get(ctx, domain); !d.Verified() {
		t.Fatal("domain not verified")
	}

	// Scan jobs and subscriptions.
	job, err := s.CreateScanJob(ctx, ScanJob{ID: "j-" + tenantID, TenantID: tenantID, Kind: OpActive, Target: "https://" + domain, Domain: domain, RPS: 100})
	if err != nil || job.State != "queued" {
		t.Fatalf("CreateScanJob = %+v, %v", job, err)
	}
	if jobs, err := s.ListScanJobs(ctx, tenantID, 10); err != nil || len(jobs) != 1 {
		t.Fatalf("ListScanJobs = %d, %v", len(jobs), err)
	}
	sub, err := s.UpsertSubscription(ctx, Subscription{TenantID: tenantID, Plan: PlanEnterprise, Seats: 5})
	if err != nil || sub.Plan != PlanEnterprise || sub.Seats != 5 {
		t.Fatalf("UpsertSubscription = %+v, %v", sub, err)
	}
	if got, err := s.GetSubscription(ctx, tenantID); err != nil || got.Plan != PlanEnterprise {
		t.Fatalf("GetSubscription = %+v, %v", got, err)
	}

	// Billing events are idempotent rows.
	ev := BillingEvent{Provider: "stripe", EventID: "evt-" + tenantID, TenantID: tenantID, Type: "payment.succeeded", Plan: PlanPro, AmountMinor: 1000, Currency: "USD"}
	if err := s.BillingEvents().Record(ctx, ev); err != nil {
		t.Fatalf("Record event: %v", err)
	}
	if has, err := s.BillingEvents().Has(ctx, "stripe", ev.EventID); err != nil || !has {
		t.Fatalf("Has = %v, %v", has, err)
	}
	if err := s.BillingEvents().Record(ctx, ev); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate event = %v, want ErrConflict", err)
	}
	if list, err := s.BillingEvents().ListByTenant(ctx, tenantID); err != nil || len(list) != 1 || list[0].Plan != PlanPro {
		t.Fatalf("ListByTenant = %+v, %v", list, err)
	}

	// Badges round-trip and expire.
	expires := now.Add(24 * time.Hour)
	if err := s.Badges().Upsert(ctx, Badge{Domain: domain, TenantID: tenantID, Score: 97, MaxRPS: 150000, Grade: "A", ExpiresAt: expires}); err != nil {
		t.Fatalf("Upsert badge: %v", err)
	}
	if got, err := s.Badges().Get(ctx, domain); err != nil || got.Score != 97 || got.MaxRPS != 150000 {
		t.Fatalf("Get badge = %+v, %v", got, err)
	}
	if _, err := s.Badges().Get(ctx, "missing-"+domain); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing badge = %v", err)
	}

	// The quota enforcer works identically on the SQL backend.
	enforcer := NewQuotaEnforcer(s)
	enforcer.Now = func() time.Time { return now }
	if dec, err := enforcer.Check(ctx, tenantID, QuotaRequest{Kind: OpActive, RPS: 150_000}); err != nil || !dec.Allowed {
		t.Fatalf("scale quota = %+v, %v", dec, err)
	}
}

// TestPostgresMigrationRoundTrip applies 003 twice (idempotency) and then the
// down migration inside a throwaway schema, so the rollback file is proven,
// not assumed.
func TestPostgresMigrationRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, testDSN())
	if err != nil {
		t.Skipf("postgres: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skipf("postgres unreachable at %q: %v", testDSN(), err)
	}
	defer pool.Close()

	schema := fmt.Sprintf("saas_mig_%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		_, _ = pool.Exec(cctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
	})
	names := []string{"003_saas_tenancy", "004_billing_badges"}
	var ups, downs [][]byte
	for _, name := range names {
		up, err := os.ReadFile(filepath.Join("..", "..", "migrations", name+".up.sql"))
		if err != nil {
			t.Fatal(err)
		}
		down, err := os.ReadFile(filepath.Join("..", "..", "migrations", name+".down.sql"))
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, up)
		downs = append(downs, down)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET search_path TO `+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `SET search_path TO public`) }()
	for i := 0; i < 2; i++ {
		for _, up := range ups {
			if _, err := conn.Exec(ctx, string(up)); err != nil {
				t.Fatalf("apply up (pass %d): %v", i+1, err)
			}
		}
	}
	for i := len(downs) - 1; i >= 0; i-- {
		if _, err := conn.Exec(ctx, string(downs[i])); err != nil {
			t.Fatalf("apply down: %v", err)
		}
	}
	var remaining int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
	                              WHERE table_schema = $1 AND table_name IN ('usage_counters','subscriptions','scan_jobs','verified_domains','billing_events','domain_badges')`,
		schema).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("%d SaaS table(s) survived the down migration", remaining)
	}
	var tiers int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
	                              WHERE table_schema = $1 AND table_name = 'tenants' AND column_name = 'plan_tier'`,
		schema).Scan(&tiers); err != nil {
		t.Fatal(err)
	}
	if tiers != 0 {
		t.Fatal("plan_tier survived the down migration")
	}
}
