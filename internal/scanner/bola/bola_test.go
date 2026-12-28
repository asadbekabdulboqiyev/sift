package bola

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRun_VulnerableAPIReturnsAObjectToB(t *testing.T) {
	t.Parallel()

	// Vulnerable: server returns the same object regardless of who asks (no owner scoping).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			// unauth blocked for this endpoint
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		// Both users get A's account object (IDOR/BOLA).
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         1001,
			"owner":      "alice",
			"account":    "ACC-ALICE-001",
			"iban":       "DE89ALICE0001",
			"balance":    1250.50,
			"email":      "alice@example.com",
			"updated_at": "2026-01-01T00:00:00Z",
			"request_id": "req-a",
		})
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-alice"},
		UserB:   map[string]string{"Authorization": "Bearer token-bob"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/1001"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Checks != 1 {
		t.Fatalf("checks=%d want 1", report.Checks)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings=%d want 1: %+v", len(report.Findings), report.Findings)
	}
	f := report.Findings[0]
	if f.Kind != "bola" {
		t.Fatalf("kind=%q want bola", f.Kind)
	}
	if f.Severity != "high" {
		t.Fatalf("severity=%q want high", f.Severity)
	}
	if f.Method != "GET" || f.Path != "/api/accounts/1001" {
		t.Fatalf("method/path=%s %s", f.Method, f.Path)
	}
	if !strings.Contains(f.Evidence, "user A") {
		t.Fatalf("evidence missing baseline reference: %q", f.Evidence)
	}
}

func TestRun_HardenedAPIScopedByOwner_NoFindings(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch auth {
		case "Bearer token-alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         1001,
				"owner":      "alice",
				"account":    "ACC-ALICE-001",
				"iban":       "DE89ALICE0001",
				"balance":    1250.50,
				"email":      "alice@example.com",
				"updated_at": "2026-01-01T00:00:00Z",
				"request_id": "req-a",
			})
		case "Bearer token-bob":
			// Properly scoped: B asking for A's object gets 403.
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "forbidden", "message": "not owner"})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
		}
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-alice"},
		UserB:   map[string]string{"Authorization": "Bearer token-bob"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/1001"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected no findings, got %+v", report.Findings)
	}
}

func TestRun_HardenedAPIScopedDifferentObject_NoBOLA(t *testing.T) {
	t.Parallel()

	// B is authenticated and gets their own object (different identity) - not BOLA.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch auth {
		case "Bearer token-alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      1001,
				"owner":   "alice",
				"account": "ACC-ALICE-001",
				"iban":    "DE89ALICE0001",
				"balance": 1250.50,
				"email":   "alice@example.com",
			})
		case "Bearer token-bob":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      2002,
				"owner":   "bob",
				"account": "ACC-BOB-002",
				"iban":    "DE89BOB0002",
				"balance": 33.00,
				"email":   "bob@example.com",
			})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
		}
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-alice"},
		UserB:   map[string]string{"Authorization": "Bearer token-bob"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/me"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected no findings, got %+v", report.Findings)
	}
}

func TestRun_AdminFunctionCallableByNormalUser_FlaggedBFLA(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/admin/users") && r.Method == http.MethodDelete:
			// Vulnerable: any authenticated user can call admin delete.
			if auth == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "deleted": true, "role": "admin-action"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer admin-token"},
		UserB:   map[string]string{"Authorization": "Bearer normal-user-token"},
	}, []Request{{
		Method: http.MethodDelete,
		Path:   "/admin/users/42",
		Body:   []byte(`{"reason":"cleanup"}`),
	}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings=%d want 1: %+v", len(report.Findings), report.Findings)
	}
	f := report.Findings[0]
	if f.Kind != "bfla" {
		t.Fatalf("kind=%q want bfla", f.Kind)
	}
	if !strings.Contains(strings.ToLower(f.Evidence), "admin") {
		t.Fatalf("evidence should mention admin shape: %q", f.Evidence)
	}
}

func TestRun_UnauthenticatedOpenEndpoint_FlaggedUnauth(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Vulnerable: returns sensitive data even without auth.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      1001,
			"owner":   "alice",
			"account": "ACC-ALICE-001",
			"iban":    "DE89ALICE0001",
			"balance": 1250.50,
		})
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-alice"},
		UserB:   map[string]string{"Authorization": "Bearer token-bob"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/1001"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Expect unauth. BOLA is deliberately NOT reported here: the anonymous
	// caller already sees the same object, so this is an authentication
	// exposure, not a broken object-level authorization one (BOLA requires the
	// unauthenticated response to differ).
	var hasUnauth, hasBOLA bool
	for _, f := range report.Findings {
		switch f.Kind {
		case "unauth":
			hasUnauth = true
		case "bola":
			hasBOLA = true
		}
	}
	if !hasUnauth {
		t.Fatalf("expected unauth finding, got %+v", report.Findings)
	}
	if hasBOLA {
		t.Fatalf("BOLA must be suppressed when unauthenticated traffic sees the same object, got %+v", report.Findings)
	}
}

func TestRun_NoFalsePositiveOn401ForB(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if auth == "Bearer token-alice" {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "owner": "alice", "account": "A1"})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-alice"},
		UserB:   map[string]string{"Authorization": "Bearer token-bob"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/1"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected no findings when B gets 401, got %+v", report.Findings)
	}
}

func TestRun_DeterministicOrdering(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Unauth open + same data => unauth+bola findings.
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "owner": "alice", "account": "A1"})
	}))
	defer srv.Close()

	reqs := []Request{
		{Method: "GET", Path: "/b"},
		{Method: "POST", Path: "/a"},
		{Method: "GET", Path: "/a"},
	}
	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer a"},
		UserB:   map[string]string{"Authorization": "Bearer b"},
	}, reqs)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Check deterministic: sorted by path, method, kind.
	for i := 1; i < len(report.Findings); i++ {
		prev, cur := report.Findings[i-1], report.Findings[i]
		if prev.Path > cur.Path {
			t.Fatalf("not sorted by path: %+v", report.Findings)
		}
		if prev.Path == cur.Path && prev.Method > cur.Method {
			t.Fatalf("not sorted by method: %+v", report.Findings)
		}
	}
}

func TestStructuralDiff_IgnoresVolatileComparesIdentity(t *testing.T) {
	t.Parallel()

	a := map[string]any{
		"id":         json.Number("1001"),
		"owner":      "alice",
		"balance":    json.Number("50"),
		"updated_at": "2026-01-01T00:00:00Z",
		"request_id": "r1",
	}
	b := map[string]any{
		"id":         json.Number("1001"),
		"owner":      "alice",
		"balance":    json.Number("50"),
		"updated_at": "2026-02-02T00:00:00Z",
		"request_id": "r2",
	}
	ma := maskVolatile(a)
	mb := maskVolatile(b)
	diffs := structuralDiff(ma, mb)
	if len(diffs) != 0 {
		t.Fatalf("expected no diffs, got %v", diffs)
	}

	// Identity mismatch should be reported.
	c := map[string]any{
		"id":      json.Number("9999"),
		"owner":   "alice",
		"balance": json.Number("50"),
	}
	mc := maskVolatile(c)
	diffs = structuralDiff(ma, mc)
	if len(diffs) == 0 {
		t.Fatalf("expected diff for identity mismatch")
	}
	found := false
	for _, d := range diffs {
		if strings.Contains(d, "id") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected id diff, got %v", diffs)
	}
}

func TestStructuralDiff_TypeAndKeyMismatch(t *testing.T) {
	t.Parallel()

	a := map[string]any{"id": json.Number("1"), "name": "alice"}
	b := map[string]any{"id": json.Number("1"), "name": "alice", "extra": true}
	diffs := structuralDiff(a, b)
	if len(diffs) == 0 {
		t.Fatalf("expected diff for missing key")
	}

	c := map[string]any{"id": json.Number("1"), "name": json.Number("2")}
	diffs = structuralDiff(a, c)
	if len(diffs) == 0 {
		t.Fatalf("expected diff for type mismatch")
	}
}

func TestRun_BoundedBodyRead(t *testing.T) {
	t.Parallel()

	big := strings.Repeat("x", 2<<20) // 2 MiB
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Pad", big[:1024])
		// Body larger than max
		_, _ = w.Write([]byte(`{"id":1,"owner":"alice","blob":"` + big + `"}`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	report, err := Run(ctx, Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer a"},
		UserB:   map[string]string{"Authorization": "Bearer a"},
		MaxBody: 1024,
	}, []Request{{Method: http.MethodGet, Path: "/big"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Should complete without OOM/panic; result doesn't matter as much as boundedness.
	_ = report
}

func TestRun_ContextCanceled(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled

	_, err := Run(ctx, Config{BaseURL: srv.URL}, []Request{{Method: "GET", Path: "/"}})
	if err == nil {
		t.Fatalf("expected context error")
	}
}

func TestRun_InvalidConfig(t *testing.T) {
	t.Parallel()
	_, err := Run(context.Background(), Config{}, []Request{{Method: "GET", Path: "/"}})
	if err == nil {
		t.Fatal("expected error for empty BaseURL")
	}
	_, err = Run(context.Background(), Config{BaseURL: "://bad"}, []Request{{Method: "GET", Path: "/"}})
	if err == nil {
		t.Fatal("expected error for bad BaseURL")
	}
}

func TestRun_AdminEndpointForbiddenForB_NoBFLA(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/admin/users") {
			if auth == "Bearer admin-token" {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "users": []string{"a", "b"}})
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "forbidden"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer admin-token"},
		UserB:   map[string]string{"Authorization": "Bearer normal"},
	}, []Request{{Method: http.MethodGet, Path: "/admin/users"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range report.Findings {
		if f.Kind == "bfla" {
			t.Fatalf("unexpected BFLA when B is 403: %+v", report.Findings)
		}
	}
}

func TestSensitiveLeaks_SamePathSameValue(t *testing.T) {
	t.Parallel()
	a := map[string]any{"id": json.Number("1"), "owner": "alice", "iban": "DE89ALICE", "balance": json.Number("100")}
	b := map[string]any{"id": json.Number("1"), "owner": "alice", "iban": "DE89ALICE", "balance": json.Number("100")}
	leaks := sensitiveLeaks(a, b)
	if len(leaks) == 0 {
		t.Fatalf("expected leaks")
	}
	// different owner => not a leak of A's value
	b2 := map[string]any{"id": json.Number("2"), "owner": "bob", "iban": "DE89BOB", "balance": json.Number("5")}
	leaks2 := sensitiveLeaks(a, b2)
	for _, l := range leaks2 {
		if strings.Contains(l, "iban") || strings.HasSuffix(l, ".owner") {
			t.Fatalf("unexpected leak for different values: %v", leaks2)
		}
	}
}
