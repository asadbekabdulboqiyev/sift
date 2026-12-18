package dashboard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/ldap"
	"github.com/asadbekabdulboqiyev/sift/internal/saml"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

// fakeLDAP implements LDAPAuthenticator.
type fakeLDAP struct {
	id    ldap.Identity
	err   error
	calls int
}

func (f *fakeLDAP) Authenticate(_ context.Context, username, password string) (ldap.Identity, error) {
	f.calls++
	if f.err != nil {
		return ldap.Identity{}, f.err
	}
	if username != "alice" || password != "pw" {
		return ldap.Identity{}, errors.New("ldap: invalid credentials")
	}
	return f.id, nil
}

// fakeSAML implements SAMLValidator over the real signed fixture.
type fakeSAML struct {
	reqID     string
	assertion *saml.Assertion
	metadata  []byte
	seen      map[string]bool
}

func (f *fakeSAML) Metadata() ([]byte, error) { return f.metadata, nil }
func (f *fakeSAML) AuthnRequest(ssoURL, relay string) (string, string, error) {
	return f.reqID, ssoURL + "?SAMLRequest=x&RelayState=" + relay, nil
}
func (f *fakeSAML) ParseResponse(raw, expected string) (*saml.Assertion, error) {
	if f.seen[expected] {
		return nil, errors.New("saml: replayed response")
	}
	if expected != f.reqID {
		return nil, errors.New("saml: unexpected request id")
	}
	f.seen[expected] = true
	return f.assertion, nil
}

func signedResponseB64(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../saml/testdata/signed-assertion.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestIssueSessionAuthenticatesAndScopesTenant(t *testing.T) {
	a := NewAuth(AuthConfig{BearerTokens: []string{"static"}, AllowedOrigins: []string{"*"}})
	defer a.Close()

	token, expires, err := a.IssueSession("cn=alice", []string{"viewer", "admin"}, "bank-a")
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	if !expires.After(time.Now()) {
		t.Fatal("session already expired")
	}
	var gotTenant string
	var gotRoles []string
	h := a.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotTenant = tenant.FromContext(r.Context())
		_, gotRoles, _ = PrincipalAndRolesFromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session token rejected: %d", rec.Code)
	}
	if gotTenant != "bank-a" {
		t.Fatalf("tenant = %q, want bank-a", gotTenant)
	}
	// The built-in admin role is never granted through an external session.
	if len(gotRoles) != 1 || gotRoles[0] != "viewer" {
		t.Fatalf("roles = %v, want [viewer]", gotRoles)
	}

	// A forged token is rejected.
	req2 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req2.Header.Set("Authorization", "Bearer "+token+"x")
	if rec := httptest.NewRecorder(); func() int {
		h.ServeHTTP(rec, req2)
		return rec.Code
	}() != http.StatusUnauthorized {
		t.Fatal("forged session token accepted")
	}
}

func TestSessionExpiresAndSweeps(t *testing.T) {
	a := NewAuth(AuthConfig{BearerTokens: []string{"static"}})
	defer a.Close()
	a.cfg.SSO.SessionTTL = time.Nanosecond
	token, _, err := a.IssueSession("u", nil, "")
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	time.Sleep(time.Millisecond)
	if _, ok := a.sessionFor(token); ok {
		t.Fatal("expired session still valid")
	}
	// Expired entries are removed by the sweep.
	token2, _, err := a.IssueSession("u", nil, "")
	if err != nil {
		t.Fatalf("IssueSession: %v", err)
	}
	a.mu.Lock()
	a.sessions[HashKey(token2)] = authSession{subject: "u", expiresAt: time.Now().Add(-time.Hour)}
	a.mu.Unlock()
	a.sweepSessions(time.Now())
	a.mu.Lock()
	_, still := a.sessions[HashKey(token2)]
	a.mu.Unlock()
	if still {
		t.Fatal("sweep kept an expired session")
	}
}

func TestAuthenticateLDAP(t *testing.T) {
	a := NewAuth(AuthConfig{BearerTokens: []string{"static"}})
	defer a.Close()
	if _, _, _, err := a.AuthenticateLDAP(context.Background(), "alice", "pw"); err == nil {
		t.Fatal("LDAP authenticated without configuration")
	}
	fake := &fakeLDAP{id: ldap.Identity{DN: "cn=alice", Groups: []string{"g1"}, Roles: []string{"operator", "admin"}}}
	a.cfg.SSO.LDAP = fake
	a.cfg.SSO.LDAPTenant = "bank-b"
	token, roles, _, err := a.AuthenticateLDAP(context.Background(), "alice", "pw")
	if err != nil {
		t.Fatalf("AuthenticateLDAP: %v", err)
	}
	if len(roles) != 1 || roles[0] != "operator" {
		t.Fatalf("roles = %v, want [operator] (admin filtered)", roles)
	}
	sess, ok := a.sessionFor(token)
	if !ok || sess.tenantID != "bank-b" {
		t.Fatalf("session = %+v, %v", sess, ok)
	}
	if _, _, _, err := a.AuthenticateLDAP(context.Background(), "alice", "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestSAMLFlowAndReplay(t *testing.T) {
	a := NewAuth(AuthConfig{BearerTokens: []string{"static"}})
	defer a.Close()
	fake := &fakeSAML{
		reqID:     "_req1",
		assertion: &saml.Assertion{NameID: "alice@example.com", Groups: []string{"sift-admins", "other"}},
		seen:      map[string]bool{},
	}
	a.cfg.SSO.SAML = fake
	a.cfg.SSO.SAMLRoleMap = map[string]string{"sift-admins": "auditor"}
	a.cfg.SSO.SAMLTenant = "bank-c"

	redirect, err := a.BeginSAMLRequest("state")
	if err != nil {
		t.Fatalf("BeginSAMLRequest: %v", err)
	}
	if !strings.Contains(redirect, "RelayState=state") {
		t.Fatalf("redirect = %q", redirect)
	}
	raw := signedResponseB64(t)
	token, roles, _, err := a.ConsumeSAMLResponse(raw)
	if err != nil {
		t.Fatalf("ConsumeSAMLResponse: %v", err)
	}
	if len(roles) != 1 || roles[0] != "auditor" {
		t.Fatalf("roles = %v", roles)
	}
	if sess, ok := a.sessionFor(token); !ok || sess.tenantID != "bank-c" || sess.subject != "alice@example.com" {
		t.Fatalf("session = %+v, %v", sess, ok)
	}
	// Replay: the request id was consumed.
	if _, _, _, err := a.ConsumeSAMLResponse(raw); err == nil {
		t.Fatal("a replayed SAML response was accepted")
	}
	// Without a pending request nothing verifies.
	a2 := NewAuth(AuthConfig{BearerTokens: []string{"static"}})
	defer a2.Close()
	a2.cfg.SSO.SAML = fake
	if _, _, _, err := a2.ConsumeSAMLResponse(raw); err == nil {
		t.Fatal("a SAML response with no pending request was accepted")
	}
}

func TestSSOEndpoints(t *testing.T) {
	s := NewServer()
	a := s.ApplyAuth(AuthOptions{Tokens: []string{"static"}, AllowedOrigins: []string{"*"}})
	defer a.Close()
	a.cfg.SSO.LDAP = &fakeLDAP{id: ldap.Identity{DN: "cn=alice", Roles: []string{"viewer"}}}
	a.cfg.SSO.SAML = &fakeSAML{reqID: "_req1", assertion: &saml.Assertion{NameID: "alice"}, metadata: []byte("<EntityDescriptor/>"), seen: map[string]bool{}}

	// LDAP login.
	body := strings.NewReader(`{"username":"alice","password":"pw"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/ldap", body)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("LDAP login = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string   `json:"token"`
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" || len(out.Roles) != 1 {
		t.Fatalf("LDAP login body = %s (%v)", rec.Body.String(), err)
	}
	// The issued token is accepted by the middleware.
	req2 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req2.Header.Set("Authorization", "Bearer "+out.Token)
	if rec2 := httptest.NewRecorder(); func() int {
		s.ServeHTTP(rec2, req2)
		return rec2.Code
	}() == http.StatusUnauthorized {
		t.Fatal("session from LDAP login was rejected by the middleware")
	}

	// Method and input errors.
	req3 := httptest.NewRequest(http.MethodGet, "/api/auth/ldap", nil)
	rec3 := httptest.NewRecorder()
	s.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/auth/ldap = %d, want 405", rec3.Code)
	}
	req4 := httptest.NewRequest(http.MethodPost, "/api/auth/ldap", strings.NewReader(`{"username":"alice","password":"pw","extra":1}`))
	rec4 := httptest.NewRecorder()
	s.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("unknown field accepted: %d", rec4.Code)
	}

	// SAML metadata.
	req5 := httptest.NewRequest(http.MethodGet, "/api/auth/saml/metadata", nil)
	rec5 := httptest.NewRecorder()
	s.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK || rec5.Body.String() != "<EntityDescriptor/>" {
		t.Fatalf("metadata = %d %q", rec5.Code, rec5.Body.String())
	}

	// SAML start + ACS.
	req6 := httptest.NewRequest(http.MethodGet, "/api/auth/saml/start", nil)
	rec6 := httptest.NewRecorder()
	s.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusOK || !strings.Contains(rec6.Body.String(), "redirect") {
		t.Fatalf("saml start = %d %q", rec6.Code, rec6.Body.String())
	}
	form := url.Values{"SAMLResponse": {signedResponseB64(t)}}.Encode()
	req7 := httptest.NewRequest(http.MethodPost, "/api/auth/saml/acs", strings.NewReader(form))
	req7.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec7 := httptest.NewRecorder()
	s.ServeHTTP(rec7, req7)
	if rec7.Code != http.StatusOK {
		t.Fatalf("ACS = %d: %s", rec7.Code, rec7.Body.String())
	}
	// Replayed ACS POST is refused.
	req8 := httptest.NewRequest(http.MethodPost, "/api/auth/saml/acs", strings.NewReader(form))
	req8.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec8 := httptest.NewRecorder()
	s.ServeHTTP(rec8, req8)
	if rec8.Code != http.StatusUnauthorized {
		t.Fatalf("replayed ACS = %d, want 401", rec8.Code)
	}
}

func TestParseGroupRoleMap(t *testing.T) {
	got, err := ParseGroupRoleMap("CN=admins,OU=g=admin; analysts = auditor ;plain=viewer")
	if err != nil {
		t.Fatalf("ParseGroupRoleMap: %v", err)
	}
	if got["CN=admins,OU=g"] != "admin" || got["analysts"] != "auditor" || got["plain"] != "viewer" {
		t.Fatalf("map = %v", got)
	}
	for _, bad := range []string{"noequals", "=role", "group="} {
		if _, err := ParseGroupRoleMap(bad); err == nil {
			t.Errorf("bad map %q accepted", bad)
		}
	}
	if m, err := ParseGroupRoleMap(""); err != nil || m != nil {
		t.Fatalf("empty map = %v, %v", m, err)
	}
}

func TestApplySSOFromEnv(t *testing.T) {
	// Nothing set: no change.
	o := AuthOptions{}
	if err := o.ApplySSOFromEnv(); err != nil || o.LDAP != nil || o.SAML != nil {
		t.Fatalf("empty env changed the options: %v %+v", err, o)
	}

	// LDAP from env.
	t.Setenv("SIFT_LDAP_URL", "ldap://127.0.0.1:389")
	t.Setenv("SIFT_LDAP_BASE_DN", "dc=example")
	t.Setenv("SIFT_LDAP_BIND_DN", "cn=svc")
	t.Setenv("SIFT_LDAP_BIND_PASSWORD", "bind-secret")
	t.Setenv("SIFT_LDAP_ROLE_MAP", "admins=operator")
	t.Setenv("SIFT_LDAP_TENANT", "bank-a")
	o = AuthOptions{}
	if err := o.ApplySSOFromEnv(); err != nil {
		t.Fatalf("ApplySSOFromEnv: %v", err)
	}
	if o.LDAP == nil || o.LDAPTenant != "bank-a" {
		t.Fatalf("LDAP not configured: %+v", o)
	}
	if !o.HasCredentials() {
		t.Fatal("SSO-only configuration does not count as credentials")
	}

	// A bad role map fails closed.
	t.Setenv("SIFT_LDAP_ROLE_MAP", "broken")
	if err := o.ApplySSOFromEnv(); err == nil {
		t.Fatal("broken role map accepted")
	}

	// A bad session TTL fails closed.
	t.Setenv("SIFT_LDAP_ROLE_MAP", "")
	t.Setenv("SIFT_SESSION_TTL", "soon")
	if err := o.ApplySSOFromEnv(); err == nil {
		t.Fatal("broken session TTL accepted")
	}
	t.Setenv("SIFT_SESSION_TTL", "2h")
	o = AuthOptions{}
	if err := o.ApplySSOFromEnv(); err != nil || o.SessionTTL != 2*time.Hour {
		t.Fatalf("session TTL = %v, %v", o.SessionTTL, err)
	}
}
