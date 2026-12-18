package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

func TestTenantFromClaims(t *testing.T) {
	a := &Auth{cfg: AuthConfig{TenantClaim: "workspace"}}
	cases := []struct {
		claims map[string]any
		want   string
	}{
		{map[string]any{"workspace": "bank-a"}, "bank-a"},
		{map[string]any{"workspace": " bank-a "}, "bank-a"},
		{map[string]any{"workspace": "../etc"}, ""},
		{map[string]any{"workspace": "a/b"}, ""},
		{map[string]any{"workspace": ""}, ""},
		{map[string]any{"workspace": 42}, ""},
		{map[string]any{"tenant": "bank-b"}, ""}, // wrong claim name
	}
	for i, c := range cases {
		if got := a.tenantFromClaims(c.claims); got != c.want {
			t.Errorf("case %d: tenantFromClaims = %q, want %q", i, got, c.want)
		}
	}
	// Default claim name.
	def := &Auth{cfg: AuthConfig{}}
	if got := def.tenantFromClaims(map[string]any{"tenant": "t1"}); got != "t1" {
		t.Errorf("default claim: %q", got)
	}
}

func TestSafeTenantValue(t *testing.T) {
	for _, ok := range []string{"t1", "bank-a", "a.b_c-d", "A9"} {
		if !safeTenantValue(ok) {
			t.Errorf("safeTenantValue(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a b", "../x", "ü", string(make([]byte, 129))} {
		if safeTenantValue(bad) {
			t.Errorf("safeTenantValue(%q) = true", bad)
		}
	}
}

// TestMiddlewareRequiresTenant proves the enforcement point: a principal whose
// credential carries no tenant is rejected when RequireTenant is on, and the
// tenant never comes from a request header.
func TestMiddlewareRequiresTenant(t *testing.T) {
	cfg := AuthConfig{BearerTokens: []string{"tok"}, AllowedOrigins: []string{"*"}}

	strict := NewAuth(cfg)
	strict.cfg.RequireTenant = true
	defer strict.Close()
	var reached bool
	h := strict.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Sift-Tenant", "bank-a") // must be ignored
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || reached {
		t.Fatalf("RequireTenant: code %d reached=%v, want 403", rec.Code, reached)
	}

	lenient := NewAuth(cfg)
	defer lenient.Close()
	var ctxTenant string
	h2 := lenient.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctxTenant = tenant.FromContext(r.Context())
	}))
	req2 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req2.Header.Set("Authorization", "Bearer tok")
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("lenient: code %d", rec2.Code)
	}
	if ctxTenant != "" {
		t.Fatalf("a header supplied a tenant: %q", ctxTenant)
	}
	if _, err := tenant.Require(req2.Context()); err == nil {
		t.Fatal("Require returned a tenant for a request that has none")
	}
}
