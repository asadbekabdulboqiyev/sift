package storage

// postgres_test.go runs the same contract against a live PostgreSQL when one
// is reachable (SIFT_TEST_PG_DSN, default: local socket in /tmp). It skips,
// never fails, on machines without a server, like the existing
// internal/store/postgres tests.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

const defaultTestDSN = "postgres:///postgres?host=/tmp"

func testDSN() string {
	if dsn := os.Getenv("SIFT_TEST_PG_DSN"); dsn != "" {
		return dsn
	}
	return defaultTestDSN
}

// newTestPG opens the database, applies the enterprise migrations and removes
// the test tenants afterwards.
func newTestPG(t *testing.T) (*PostgresStore, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenPostgres(ctx, PostgresConfig{DSN: testDSN()})
	if err != nil {
		t.Skipf("postgres unreachable at %q: %v", testDSN(), err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx, os.DirFS("../../migrations")); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	tenant := fmt.Sprintf("t-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		for _, table := range []string{"translog_heads", "translog_logs", "translog_leaves", "authz_audit", "reports", "audit_jobs"} {
			_, _ = s.pool.Exec(cctx, "DELETE FROM "+table+" WHERE tenant_id=$1", tenant)
		}
	})
	return s, tenant
}

func TestPostgresJobs(t *testing.T) {
	ctx := context.Background()
	s, tenant := newTestPG(t)
	jobs := s.AuditJobs()
	other := tenant + "-other"

	created, err := jobs.Create(ctx, AuditJob{ID: "job-1", TenantID: tenant, TargetURL: "https://a.example", State: "queued", Stages: []byte(`{"scan":"done"}`)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := jobs.Create(ctx, AuditJob{ID: "job-1", TenantID: tenant}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Create = %v, want ErrConflict", err)
	}
	got, err := jobs.Get(ctx, tenant, "job-1")
	if err != nil || got.TargetURL != "https://a.example" || string(got.Stages) != `{"scan": "done"}` {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := jobs.Get(ctx, other, "job-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Get = %v, want ErrNotFound", err)
	}
	if _, err := jobs.Get(ctx, "", "job-1"); !errors.Is(err, ErrTenantRequired) {
		t.Fatalf("empty tenant Get = %v", err)
	}

	upd, err := jobs.Update(ctx, AuditJob{ID: "job-1", TenantID: tenant, TargetURL: "https://a.example", State: "done"})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !upd.UpdatedAt.After(created.UpdatedAt) {
		t.Fatalf("UpdatedAt did not advance: %v -> %v", created.UpdatedAt, upd.UpdatedAt)
	}
	if _, err := jobs.Update(ctx, AuditJob{ID: "absent", TenantID: tenant}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update of missing job = %v", err)
	}
	list, err := jobs.List(ctx, tenant, 0)
	if err != nil || len(list) != 1 || list[0].ID != "job-1" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list, _ := jobs.List(ctx, other, 0); len(list) != 0 {
		t.Fatalf("cross-tenant List = %+v", list)
	}
	if err := jobs.Delete(ctx, tenant, "job-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := jobs.Delete(ctx, tenant, "job-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v", err)
	}
}

func TestPostgresReports(t *testing.T) {
	ctx := context.Background()
	s, tenant := newTestPG(t)
	reports := s.Reports()
	if _, err := reports.Put(ctx, Report{ID: "r1", TenantID: tenant, Kind: ReportKindRun, Payload: []byte("p1")}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := reports.Put(ctx, Report{ID: "r1", TenantID: tenant, Kind: ReportKindRun}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Put = %v", err)
	}
	got, err := reports.Get(ctx, tenant, "r1")
	if err != nil || string(got.Payload) != "p1" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := reports.Get(ctx, tenant+"-other", "r1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Get = %v", err)
	}
	list, err := reports.List(ctx, tenant, ReportKindRun, 0)
	if err != nil || len(list) != 1 || list[0].Payload != nil {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list, _ := reports.List(ctx, tenant, ReportKindCertificate, 0); len(list) != 0 {
		t.Fatalf("kind filter leaked: %+v", list)
	}
}

func TestPostgresAuthzAudit(t *testing.T) {
	ctx := context.Background()
	s, tenant := newTestPG(t)
	a := s.AuthzAudits()
	for i := 0; i < 3; i++ {
		e, err := a.Append(ctx, tenant, authz.Entry{Action: "loadtest", Allowed: true})
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		if e.Seq != int64(i+1) || e.Hash == "" {
			t.Fatalf("entry %d = %+v", i, e)
		}
	}
	list, err := a.List(ctx, tenant, 0)
	if err != nil || len(list) != 3 || list[2].Seq != 3 {
		t.Fatalf("List = %d, %v", len(list), err)
	}
	n, err := a.Verify(ctx, tenant)
	if err != nil || n != 3 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if n, err := a.Verify(ctx, tenant+"-empty"); err != nil || n != 0 {
		t.Fatalf("Verify empty = %d, %v", n, err)
	}
	// Tampering with a stored entry breaks the chain.
	if _, err := s.pool.Exec(ctx, `UPDATE authz_audit SET entry=jsonb_set(entry,'{action}','"tampered"') WHERE tenant_id=$1 AND seq=2`, tenant); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := a.Verify(ctx, tenant); err == nil {
		t.Fatal("Verify accepted a tampered chain")
	}
}

func TestPostgresTransLog(t *testing.T) {
	ctx := context.Background()
	s, tenant := newTestPG(t)
	tr := s.TransLogs()

	var hashes []trustkernel.Hash
	for i := 0; i < 4; i++ {
		data := []byte{byte('a' + i)}
		leaf, err := tr.AppendLeaf(ctx, tenant, "log-1", data)
		if err != nil {
			t.Fatalf("AppendLeaf: %v", err)
		}
		if leaf.Index != int64(i) {
			t.Fatalf("index = %d, want %d", leaf.Index, i)
		}
		hashes = append(hashes, trustkernel.LeafHash(data))
	}
	size, root, err := tr.Root(ctx, tenant, "log-1")
	want := trustkernel.MerkleRoot(hashes)
	if err != nil || size != 4 || !bytes.Equal(root, want[:]) {
		t.Fatalf("Root = %d %x, %v (want %x)", size, root, err, want)
	}
	if n, err := tr.Size(ctx, tenant, "log-1"); err != nil || n != 4 {
		t.Fatalf("Size = %d, %v", n, err)
	}
	leaf, err := tr.Leaf(ctx, tenant, "log-1", 2)
	if err != nil || !bytes.Equal(leaf.Data, []byte("c")) {
		t.Fatalf("Leaf = %+v, %v", leaf, err)
	}
	if _, err := tr.Leaf(ctx, tenant, "log-1", 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Leaf = %v", err)
	}
	if _, err := tr.Leaf(ctx, tenant+"-other", "log-1", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Leaf = %v", err)
	}
	if n, _ := tr.Size(ctx, tenant+"-other", "log-1"); n != 0 {
		t.Fatalf("cross-tenant Size = %d", n)
	}

	head := SignedTreeHead{TenantID: tenant, LogID: "log-1", TreeSize: 4, RootHash: root, Timestamp: time.Now().UTC(), Signature: []byte("sig"), SignerKey: []byte("key")}
	if err := tr.PutSignedHead(ctx, head); err != nil {
		t.Fatalf("PutSignedHead: %v", err)
	}
	if got, err := tr.LatestSignedHead(ctx, tenant, "log-1"); err != nil || got.TreeSize != 4 {
		t.Fatalf("LatestSignedHead = %+v, %v", got, err)
	}
	fork := head
	fork.RootHash = make([]byte, 32)
	if err := tr.PutSignedHead(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatalf("fork PutSignedHead = %v", err)
	}
	if _, err := tr.LatestSignedHead(ctx, tenant+"-other", "log-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant LatestSignedHead = %v", err)
	}
}

// TestPostgresTransLogConcurrentAppends proves the row lock: parallel appends
// must produce a gapless index range and a tree that matches its leaves.
func TestPostgresTransLogConcurrentAppends(t *testing.T) {
	ctx := context.Background()
	s, tenant := newTestPG(t)
	tr := s.TransLogs()

	const writers = 8
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := tr.AppendLeaf(ctx, tenant, "log-c", []byte(fmt.Sprintf("leaf-%d", i))); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AppendLeaf: %v", err)
	}
	size, root, err := tr.Root(ctx, tenant, "log-c")
	if err != nil || size != writers {
		t.Fatalf("Root = %d, %v (want %d)", size, err, writers)
	}
	var hashes []trustkernel.Hash
	for i := int64(0); i < writers; i++ {
		leaf, err := tr.Leaf(ctx, tenant, "log-c", i)
		if err != nil {
			t.Fatalf("Leaf %d: %v", i, err)
		}
		hashes = append(hashes, trustkernel.LeafHash(leaf.Data))
	}
	want := trustkernel.MerkleRoot(hashes)
	if !bytes.Equal(root, want[:]) {
		t.Fatal("root does not match the stored leaves")
	}
}
