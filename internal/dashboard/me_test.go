package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/rbac"
)

func decodeMeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v body=%s", err, rec.Body.String())
	}
	return out
}

func rolesFromBody(t *testing.T, body map[string]any) []string {
	t.Helper()
	raw, ok := body["roles"]
	if !ok {
		t.Fatalf("roles missing: %#v", body)
	}
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("roles not array: %#v", raw)
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("role not string: %#v", v)
		}
		out = append(out, s)
	}
	return out
}

func permsFromBody(t *testing.T, body map[string]any) []string {
	t.Helper()
	raw, ok := body["permissions"]
	if !ok {
		t.Fatalf("permissions missing: %#v", body)
	}
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("permissions not array: %#v", raw)
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("permission not string: %#v", v)
		}
		out = append(out, s)
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestHandleMe(t *testing.T) {
	t.Run("no principal in context returns local identity", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		body := decodeMeBody(t, rec)
		if got := body["subject"]; got != "local" {
			t.Errorf("subject = %v, want local", got)
		}
		if got := body["rbac_enabled"]; got != false {
			t.Errorf("rbac_enabled = %v, want false", got)
		}
		roles := rolesFromBody(t, body)
		if len(roles) != 0 {
			t.Errorf("roles = %v, want empty", roles)
		}
		if _, exists := body["permissions"]; exists {
			t.Errorf("permissions must be absent when rbac is off: %#v", body["permissions"])
		}
	})

	t.Run("principal with roles rbac off echoes roles without permissions", func(t *testing.T) {
		s := &Server{rbacEnabled: false}
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req = req.WithContext(WithPrincipalAndRoles(req.Context(), "alice", []string{rbac.RoleViewer}))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		body := decodeMeBody(t, rec)
		if got := body["subject"]; got != "alice" {
			t.Errorf("subject = %v, want alice", got)
		}
		if got := body["rbac_enabled"]; got != false {
			t.Errorf("rbac_enabled = %v, want false", got)
		}
		roles := rolesFromBody(t, body)
		if len(roles) != 1 || roles[0] != rbac.RoleViewer {
			t.Errorf("roles = %v, want [viewer]", roles)
		}
		if _, exists := body["permissions"]; exists {
			t.Errorf("permissions must be absent when rbac is off: %#v", body["permissions"])
		}
	})

	t.Run("rbac on admin role includes admin permission", func(t *testing.T) {
		a := NewAuth(AuthConfig{RBACEnabled: true})
		defer a.Close()
		s := &Server{rbacEnabled: true}
		s.SetPermissionReporter(a.EffectivePermissions)

		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req = req.WithContext(WithPrincipalAndRoles(req.Context(), "root", []string{rbac.RoleAdmin}))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		body := decodeMeBody(t, rec)
		if got := body["rbac_enabled"]; got != true {
			t.Errorf("rbac_enabled = %v, want true", got)
		}
		perms := permsFromBody(t, body)
		for _, want := range []string{rbac.PermAdmin, rbac.PermRun, rbac.PermView, rbac.PermAuditRead} {
			if !containsString(perms, want) {
				t.Errorf("permissions %v missing %s", perms, want)
			}
		}
	})

	t.Run("rbac on viewer role has no admin permission", func(t *testing.T) {
		a := NewAuth(AuthConfig{RBACEnabled: true})
		defer a.Close()
		s := &Server{rbacEnabled: true}
		s.SetPermissionReporter(a.EffectivePermissions)

		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req = req.WithContext(WithPrincipalAndRoles(req.Context(), "bob", []string{rbac.RoleViewer}))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		body := decodeMeBody(t, rec)
		perms := permsFromBody(t, body)
		if !containsString(perms, rbac.PermView) {
			t.Errorf("permissions %v missing %s", perms, rbac.PermView)
		}
		if containsString(perms, rbac.PermAdmin) {
			t.Errorf("viewer must not hold admin permission: %v", perms)
		}
		if containsString(perms, rbac.PermRun) {
			t.Errorf("viewer must not hold run permission: %v", perms)
		}
	})

	t.Run("explicit role permissions are reflected exactly", func(t *testing.T) {
		// "ops" is not a built-in role; explicit permissions are configured via
		// the overloaded RBACRoles map (role-name -> permissions). /api/me must
		// report exactly what rbacAllowed would grant, not built-in defaults.
		a := NewAuth(AuthConfig{
			RBACEnabled: true,
			RBACRoles: map[string][]string{
				"ops": {rbac.PermAdmin, rbac.PermView},
			},
		})
		defer a.Close()
		s := &Server{rbacEnabled: true}
		s.SetPermissionReporter(a.EffectivePermissions)

		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req = req.WithContext(WithPrincipalAndRoles(req.Context(), "carol", []string{"ops"}))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		perms := permsFromBody(t, decodeMeBody(t, rec))
		if !containsString(perms, rbac.PermAdmin) || !containsString(perms, rbac.PermView) {
			t.Errorf("permissions %v missing explicitly granted perms", perms)
		}
		if containsString(perms, rbac.PermRun) || containsString(perms, rbac.PermAuditRead) {
			t.Errorf("permissions %v must not include perms the explicit config did not grant", perms)
		}
	})

	t.Run("explicit config overrides defaults that would imply a permission", func(t *testing.T) {
		// Built-in "viewer" defaults to tests:view only. The explicit config
		// grants tests:run but NOT tests:view. Enforcement (rbacAllowed) uses
		// the explicit entry, so /api/me must follow enforcement, not defaults.
		a := NewAuth(AuthConfig{
			RBACEnabled: true,
			RBACRoles: map[string][]string{
				"viewer": {rbac.PermRun},
			},
		})
		defer a.Close()
		s := &Server{rbacEnabled: true}
		s.SetPermissionReporter(a.EffectivePermissions)

		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req = req.WithContext(WithPrincipalAndRoles(req.Context(), "dave", []string{"viewer"}))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 body=%s", rec.Code, rec.Body.String())
		}
		perms := permsFromBody(t, decodeMeBody(t, rec))
		if !containsString(perms, rbac.PermRun) {
			t.Errorf("permissions %v missing explicitly granted %s", perms, rbac.PermRun)
		}
		if containsString(perms, rbac.PermView) {
			t.Errorf("permissions %v must not include default %s removed by explicit config", perms, rbac.PermView)
		}
		if containsString(perms, rbac.PermAdmin) {
			t.Errorf("permissions %v must not include admin", perms)
		}
	})

	t.Run("authenticated principal with no roles can still GET /api/me through middleware", func(t *testing.T) {
		srv := &Server{}
		a := srv.ApplyAuth(AuthOptions{
			Tokens:      []string{"tok"},
			RBACEnabled: true,
		})
		if a == nil {
			t.Fatal("ApplyAuth returned nil")
		}
		defer a.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (me must be exempt from RBAC perm check); body=%s", rec.Code, rec.Body.String())
		}
		body := decodeMeBody(t, rec)
		if got := body["rbac_enabled"]; got != true {
			t.Errorf("rbac_enabled = %v, want true", got)
		}
		roles := rolesFromBody(t, body)
		if len(roles) != 0 {
			t.Errorf("roles = %v, want empty for unmapped principal", roles)
		}
		perms := permsFromBody(t, body)
		if len(perms) != 0 {
			t.Errorf("permissions = %v, want empty for roleless principal", perms)
		}
	})

	t.Run("non-GET /api/me stays subject to RBAC", func(t *testing.T) {
		srv := &Server{}
		a := srv.ApplyAuth(AuthOptions{
			Tokens:      []string{"tok"},
			RBACEnabled: true,
		})
		if a == nil {
			t.Fatal("ApplyAuth returned nil")
		}
		defer a.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/me", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (only GET /api/me is exempt from RBAC); body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("method not allowed", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodPost, "/api/me", strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		s.handleMe(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
	})
}
