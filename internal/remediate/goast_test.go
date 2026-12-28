package remediate

import (
	"strings"
	"testing"
)

// applyOne runs one Go rule over source and returns the formatted result.
func applyOne(t *testing.T, rule goRewrite, src string) (string, []Fix) {
	t.Helper()
	out, fixes, err := applyGo(rule)("fixture.go", []byte(src))
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return string(out), fixes
}

func mustContain(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output is missing %q:\n%s", want, got)
		}
	}
}

func TestRuleSQLConcat(t *testing.T) {
	src := `package p

import (
	"database/sql"
	"fmt"
)

func f(db *sql.DB, ctx context.Context, id string, name string) {
	db.Query("SELECT * FROM users WHERE id = " + id)
	db.QueryContext(ctx, "SELECT * FROM t WHERE a = "+id+" AND b = "+name)
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %d AND name = %s", id, name))
	db.Exec("UPDATE t SET x = ? WHERE id = ?", 1, id)
	log.Printf("user %s", id)
}
`
	got, fixes := applyOne(t, ruleSQLConcat, src)
	mustContain(t, got,
		`db.Query("SELECT * FROM users WHERE id = ?", id)`,
		`db.QueryContext(ctx, "SELECT * FROM t WHERE a = ? AND b = ?", id, name)`,
		`db.Query("SELECT * FROM t WHERE id = ? AND name = ?", id, name)`,
	)
	// The Sprintf call itself must be gone, replaced by a literal + args.
	if strings.Contains(got, `fmt.Sprintf("SELECT`) {
		t.Errorf("Sprintf was not unwrapped:\n%s", got)
	}
	// Already-parameterized SQL and non-SQL calls are untouched.
	mustContain(t, got, `db.Exec("UPDATE t SET x = ? WHERE id = ?", 1, id)`, `log.Printf`)
	if len(fixes) != 3 {
		t.Fatalf("fixes = %d (%v), want 3", len(fixes), fixes)
	}
	for _, f := range fixes {
		if f.RuleID != "go/sql-concat" || f.Line == 0 {
			t.Errorf("bad fix metadata: %+v", f)
		}
	}
	// Idempotent: the rewritten file has no concatenated SQL left.
	if again, _ := applyOne(t, ruleSQLConcat, got); again != got {
		t.Errorf("rule is not idempotent:\n%s", again)
	}
}

func TestRuleSQLConcatRefusesUnsafeRewrites(t *testing.T) {
	for name, src := range map[string]string{
		"star width": `package p
func f(db *sql.DB, a string) { db.Query(fmt.Sprintf("SELECT %*s", 1, a)) }`,
		"verb count mismatch": `package p
func f(db *sql.DB, a string) { db.Query(fmt.Sprintf("SELECT %s %s", a)) }`,
		"single expr concat": `package p
func f(db *sql.DB, a, b string) { db.Query(a + b) }`,
	} {
		got, fixes := applyOne(t, ruleSQLConcat, src)
		if len(fixes) != 0 || got != src {
			t.Errorf("%s: rule fired (%v):\n%s", name, fixes, got)
		}
	}
}

func TestRuleTLSConfig(t *testing.T) {
	src := `package p

import "crypto/tls"

func f() {
	a := &tls.Config{MinVersion: tls.VersionTLS10}
	b := &tls.Config{MinVersion: 0, Certificates: certs}
	c := &tls.Config{InsecureSkipVerify: true}
	d := &tls.Config{Certificates: certs, NextProtos: []string{"h2"}}
	e := &tls.Config{MinVersion: tls.VersionTLS13}
	_ = a; _ = b; _ = c; _ = d; _ = e
}
`
	got, fixes := applyOne(t, ruleTLSConfig, src)
	mustContain(t, got,
		`&tls.Config{MinVersion: tls.VersionTLS12}`,
		`InsecureSkipVerify: false`,
		`Certificates: certs, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}`,
	)
	if strings.Contains(got, "VersionTLS10") || strings.Contains(got, "MinVersion: 0") {
		t.Errorf("weak TLS survived:\n%s", got)
	}
	if !strings.Contains(got, `MinVersion: tls.VersionTLS13`) {
		t.Errorf("TLS 1.3 was downgraded:\n%s", got)
	}
	// a: raise, b: raise, c: skip-verify + missing MinVersion, d: missing.
	if len(fixes) != 5 {
		t.Fatalf("fixes = %d (%v), want 5", len(fixes), fixes)
	}
	if again, _ := applyOne(t, ruleTLSConfig, got); again != got {
		t.Errorf("rule is not idempotent:\n%s", again)
	}
}

func TestRuleMutexGuard(t *testing.T) {
	src := `package p

import "sync"

type Store struct {
	mu   sync.Mutex
	data map[string]int
	note string
}

func (s *Store) Put(k string, v int) {
	s.data[k] = v
}

func (s *Store) Get(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data[k]
}

func (s *Store) Note(n string) {
	s.note = n
}
`
	got, fixes := applyOne(t, ruleMutexGuard, src)
	mustContain(t, got,
		"func (s *Store) Put(k string, v int) {\n\ts.mu.Lock()\n\tdefer s.mu.Unlock()\n\ts.data[k] = v\n}",
	)
	if strings.Count(got, "s.mu.Lock()") != 2 { // Put inserted, Get already had one
		t.Errorf("lock count wrong:\n%s", got)
	}
	if len(fixes) != 1 || !strings.Contains(fixes[0].Detail, "data") {
		t.Fatalf("fixes = %v, want one for the data map", fixes)
	}
	if again, _ := applyOne(t, ruleMutexGuard, got); again != got {
		t.Errorf("rule is not idempotent:\n%s", again)
	}
}

func TestRuleSecurityHeaders(t *testing.T) {
	src := `package p

import "net/http"

func routes(mux *http.ServeMux) {
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/named", named)
}

func named(w http.ResponseWriter, r *http.Request) {}
`
	got, fixes := applyOne(t, ruleSecurityHeaders, src)
	mustContain(t, got,
		`w.Header().Set("X-Content-Type-Options", "nosniff")`,
		`w.Header().Set("X-Frame-Options", "DENY")`,
		`w.Header().Set("Content-Security-Policy", "default-src 'self'")`,
	)
	if len(fixes) != 1 {
		t.Fatalf("fixes = %v, want 1", fixes)
	}
	// The /safe handler keeps exactly its one header.
	if strings.Count(got, `X-Content-Type-Options`) != 2 {
		t.Errorf("header count wrong:\n%s", got)
	}
	if again, _ := applyOne(t, ruleSecurityHeaders, got); again != got {
		t.Errorf("rule is not idempotent:\n%s", again)
	}
}
