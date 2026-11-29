package auth

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// authTestState is shared server-side state for the auth test servers.
type authTestState struct {
	mu         sync.Mutex
	validToken string // session token currently accepted by /protected
	logins     int    // number of times /login was hit
	csrfOK     bool   // whether the server expects the csrf_token field
}

func (st *authTestState) setValid(tok string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.validToken = tok
}

func (st *authTestState) currentValid() string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.validToken
}

// newAuthTestServer starts a test origin with /login and /protected.
//
// /login accepts user=admin, pw=s3cret and csrf_token=csrf-42 (when enabled),
// issues a fresh session cookie per successful login and answers wrong
// credentials with HTTP 200 + "invalid credentials" (like many real apps).
// /protected serves content only for a cookie matching the latest token.
// With rejectAll, /protected always answers 401 (for retry-guard tests).
func newAuthTestServer(t *testing.T, st *authTestState, rejectAll bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.logins++
		n := st.logins
		st.mu.Unlock()

		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostFormValue("user") != "admin" ||
			r.PostFormValue("pw") != "s3cret" ||
			(st.csrfOK && r.PostFormValue("csrf_token") != "csrf-42") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>invalid credentials, please retry</html>"))
			return
		}
		tok := fmt.Sprintf("sess-%d-%d", n, time.Now().UnixNano())
		st.setValid(tok)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: tok, Path: "/"})
		_, _ = w.Write([]byte("<html>dashboard home</html>"))
	})
	mux.HandleFunc("/bounce", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/protected", http.StatusFound)
	})
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if rejectAll || err != nil || c.Value == "" || c.Value != st.currentValid() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
		_, _ = w.Write([]byte("top secret area"))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// formCfg builds a form-auth config pointing at srv with CSRF required.
func formCfg(srvURL string) AuthConfig {
	return AuthConfig{
		Type:          AuthForm,
		LoginURL:      srvURL + "/login",
		UsernameField: "user",
		PasswordField: "pw",
		Username:      "admin",
		Password:      "s3cret",
		SuccessMatch:  "dashboard",
		ExtraFields:   map[string]string{"csrf_token": "csrf-42"},
	}
}

func TestAuthFormLoginSuccessAndFetch(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, false)

	sess, err := NewAuthSession(formCfg(srv.URL), 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	if !sess.OK() {
		t.Fatal("expected OK() == true after successful login")
	}
	if sess.Type() != AuthForm {
		t.Fatalf("Type() = %v, want form", sess.Type())
	}
	if sess.Client() == nil || sess.Client().Timeout <= 0 {
		t.Fatal("Client() must be non-nil with timeout applied")
	}

	resp, err := sess.Client().Get(srv.URL + "/protected")
	if err != nil {
		t.Fatalf("GET /protected: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/protected status = %d, want 200", resp.StatusCode)
	}
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "top secret area") {
		t.Fatalf("unexpected /protected body %q", string(buf[:n]))
	}

	// The client must follow redirects while carrying the session.
	resp2, err := sess.Client().Get(srv.URL + "/bounce")
	if err != nil {
		t.Fatalf("GET /bounce: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("/bounce -> /protected status = %d, want 200 after redirect", resp2.StatusCode)
	}
}

func TestAuthFormWrongPassword(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, false)

	cfg := formCfg(srv.URL)
	cfg.Password = "definitely-not-the-password"

	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if sess == nil {
		t.Fatal("expected a session object even when login fails")
	}
	if sess.OK() {
		t.Fatal("OK() must be false after failed login")
	}
	for _, secret := range []string{cfg.Password, "s3cret"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks credential %q: %s", secret, err.Error())
		}
	}
}

func TestAuthFormFailureMatch(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, false)

	cfg := formCfg(srv.URL)
	cfg.Password = "definitely-not-the-password"
	cfg.SuccessMatch = "" // rely on FailureMatch instead
	cfg.FailureMatch = "invalid credentials"

	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err == nil {
		t.Fatal("expected error when FailureMatch appears in response")
	}
	if sess != nil && sess.OK() {
		t.Fatal("OK() must be false when FailureMatch matched")
	}
}

func TestAuthFormRejectedWith401(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("nope"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := formCfg(srv.URL)
	cfg.ExtraFields = nil // server ignores everything anyway

	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err == nil {
		t.Fatal("expected error on HTTP 401 login")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("error should mention HTTP 401, got: %s", err.Error())
	}
	if sess != nil && sess.OK() {
		t.Fatal("OK() must be false on rejected login")
	}
}

func TestAuthFormRequiresExtraFields(t *testing.T) {
	st := &authTestState{csrfOK: true} // server enforces csrf_token=csrf-42
	srv := newAuthTestServer(t, st, false)

	cfg := formCfg(srv.URL)
	cfg.ExtraFields = nil // missing CSRF -> server rejects

	if _, err := NewAuthSession(cfg, 5*time.Second); err == nil {
		t.Fatal("expected login failure without required csrf extra field")
	}

	cfg.ExtraFields = map[string]string{"csrf_token": "csrf-42"}
	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("login with csrf should succeed: %v", err)
	}
	if !sess.OK() {
		t.Fatal("expected OK() with csrf submitted")
	}
}

func TestAuthCookieMode(t *testing.T) {
	var got atomicString
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.set(r.Header.Get("Cookie"))
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sess, err := NewAuthSession(AuthConfig{Type: AuthCookie, Cookie: "k1=v1; k2=v2"}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	if !sess.OK() || sess.Type() != AuthCookie {
		t.Fatalf("cookie mode misconfigured: OK=%v type=%v", sess.OK(), sess.Type())
	}
	resp, err := sess.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if got.get() != "k1=v1; k2=v2" {
		t.Fatalf("Cookie header = %q, want exact static override", got.get())
	}
}

func TestAuthHeaderMode(t *testing.T) {
	var got atomicString
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.set(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cfg := AuthConfig{Type: AuthHeader, HeaderName: "Authorization", HeaderValue: "Bearer tok-abc"}
	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	if sess.Type() != AuthHeader {
		t.Fatalf("Type() = %v, want header", sess.Type())
	}
	resp, err := sess.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if got.get() != "Bearer tok-abc" {
		t.Fatalf("Authorization = %q, want %q", got.get(), "Bearer tok-abc")
	}
}

func TestAuthValidationAndNone(t *testing.T) {
	if _, err := NewAuthSession(AuthConfig{Type: AuthType(99)}, time.Second); err == nil {
		t.Fatal("expected error for unknown auth type")
	}
	if _, err := NewAuthSession(AuthConfig{Type: AuthCookie, Cookie: "   "}, time.Second); err == nil {
		t.Fatal("expected error for empty cookie")
	}
	if _, err := NewAuthSession(AuthConfig{Type: AuthHeader, HeaderName: "X", HeaderValue: ""}, time.Second); err == nil {
		t.Fatal("expected error for empty header value")
	}
	if _, err := NewAuthSession(AuthConfig{Type: AuthForm}, time.Second); err == nil {
		t.Fatal("expected error for form auth without login_url")
	}

	sess, err := NewAuthSession(AuthConfig{Type: AuthNone}, time.Second)
	if err != nil {
		t.Fatalf("AuthNone: %v", err)
	}
	if !sess.OK() || sess.Refresh() != nil || sess.Client() == nil {
		t.Fatal("AuthNone must yield valid no-op session")
	}
}

func TestAuthRefreshReissuesSession(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, false)

	sess, err := NewAuthSession(formCfg(srv.URL), 5*time.Second)
	if err != nil {
		t.Fatalf("initial login: %v", err)
	}
	st.mu.Lock()
	initialLogins := st.logins
	st.mu.Unlock()
	if initialLogins != 1 {
		t.Fatalf("logins = %d, want 1 after construction", initialLogins)
	}

	// Simulate server-side invalidation of the current session.
	st.setValid("")
	if err := sess.Refresh(); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	st.mu.Lock()
	afterRefresh := st.logins
	st.mu.Unlock()
	if afterRefresh != 2 {
		t.Fatalf("logins after Refresh = %d, want 2", afterRefresh)
	}

	resp, err := sess.Client().Get(srv.URL + "/protected")
	if err != nil {
		t.Fatalf("GET /protected after Refresh: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/protected status = %d, want 200 after refresh", resp.StatusCode)
	}
}

func TestAuthAutoReauthOnExpiry(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, false)

	sess, err := NewAuthSession(formCfg(srv.URL), 5*time.Second)
	if err != nil {
		t.Fatalf("initial login: %v", err)
	}

	// Expire the session server-side AFTER the client obtained its cookie:
	// the next request gets a 401, triggers one transparent re-login and
	// succeeds on the automatic retry.
	st.setValid("")

	resp, err := sess.Client().Get(srv.URL + "/protected")
	if err != nil {
		t.Fatalf("GET /protected: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/protected status = %d, want auto-reauthenticated 200", resp.StatusCode)
	}
	st.mu.Lock()
	logins := st.logins
	st.mu.Unlock()
	if logins != 2 {
		t.Fatalf("logins = %d, want exactly one transparent re-login (2 total)", logins)
	}
}

func TestAuthAutoReauthRetriesOnce(t *testing.T) {
	st := &authTestState{csrfOK: true}
	srv := newAuthTestServer(t, st, true) // /protected rejects everything

	sess, err := NewAuthSession(formCfg(srv.URL), 5*time.Second)
	if err != nil {
		t.Fatalf("initial login: %v", err)
	}

	resp, err := sess.Client().Get(srv.URL + "/protected")
	if err != nil {
		t.Fatalf("GET /protected: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("persistent 401 expected to reach caller, got %d", resp.StatusCode)
	}
	st.mu.Lock()
	logins := st.logins
	st.mu.Unlock()
	if logins != 2 {
		t.Fatalf("logins = %d, want 2 (initial + single guarded retry)", logins)
	}
}

// atomicString is a tiny thread-safe string cell for handler assertions.
type atomicString struct {
	mu sync.Mutex
	v  string
}

func (a *atomicString) set(v string) {
	a.mu.Lock()
	a.v = v
	a.mu.Unlock()
}

func (a *atomicString) get() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.v
}

// TestAuthCredentialsNotLeakedOnCrossHostRedirect verifies that a redirect
// leaving the original host surfaces the redirect response instead of
// re-issuing the authenticated request at a foreign host. The injected
// Authorization header must never reach the second origin.
func TestAuthCredentialsNotLeakedOnCrossHostRedirect(t *testing.T) {
	var (
		hits int32
		got  atomicString
	)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		syncAtomicAdd(&hits, 1)
		got.set(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer origin.Close()

	cfg := AuthConfig{
		Type:        AuthHeader,
		HeaderName:  "Authorization",
		HeaderValue: "Bearer top-secret-token",
	}
	sess, err := NewAuthSession(cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}

	resp, err := sess.Client().Get(origin.URL + "/start")
	if err != nil {
		t.Fatalf("GET /start: %v", err)
	}
	resp.Body.Close()

	// The redirect response is surfaced untouched (ErrUseLastResponse)…
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect response status = %d, want 302", resp.StatusCode)
	}
	// …and the foreign origin was never contacted with the credential.
	if n := syncAtomicLoad(&hits); n != 0 {
		t.Fatalf("foreign host was contacted %d time(s); leaked header = %q", n, got.get())
	}
	if got.get() != "" {
		t.Fatalf("credential leaked to foreign host: %q", got.get())
	}
}

func TestAuthCookieNotLeakedOnCrossHostRedirect(t *testing.T) {
	var (
		hits int32
		got  atomicString
	)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		syncAtomicAdd(&hits, 1)
		got.set(r.Header.Get("Cookie"))
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer origin.Close()

	sess, err := NewAuthSession(AuthConfig{Type: AuthCookie, Cookie: "session=super-secret"}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}

	resp, err := sess.Client().Get(origin.URL + "/start")
	if err != nil {
		t.Fatalf("GET /start: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect response status = %d, want 302", resp.StatusCode)
	}
	if n := syncAtomicLoad(&hits); n != 0 {
		t.Fatalf("foreign host was contacted %d time(s); leaked cookie = %q", n, got.get())
	}
	if got.get() != "" {
		t.Fatalf("cookie leaked to foreign host: %q", got.get())
	}
}

func syncAtomicAdd(p *int32, v int32) { atomic.AddInt32(p, v) }
func syncAtomicLoad(p *int32) int32   { return atomic.LoadInt32(p) }

// TestClientWithDialControlPreservesInjection proves the dial-controlled clone
// still carries static credential injection: callers swap this client into
// crawlers and scanners and must not lose authentication.
func TestClientWithDialControlPreservesInjection(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	sess, err := NewAuthSession(AuthConfig{Type: AuthCookie, Cookie: "k1=v1"}, time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	client := sess.ClientWithDialControl(func(network, address string, c syscall.RawConn) error {
		return nil
	})
	if client == sess.Client() {
		t.Fatal("ClientWithDialControl returned the original client")
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_ = resp.Body.Close()
	if gotCookie != "k1=v1" {
		t.Fatalf("Cookie header = %q, want k1=v1", gotCookie)
	}
}

// TestClientWithDialControlRefuses proves a refusal on the clone blocks the
// request instead of silently falling back to an uncontrolled transport.
func TestClientWithDialControlRefuses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "should not be reached")
	}))
	defer srv.Close()

	sess, err := NewAuthSession(AuthConfig{Type: AuthCookie, Cookie: "k1=v1"}, time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	defer sess.Close()
	client := sess.ClientWithDialControl(func(network, address string, c syscall.RawConn) error {
		return errors.New("blocked by test gate")
	})
	resp, err := client.Get(srv.URL)
	if err == nil {
		// A controlled client is pinned to the local guard proxy; the
		// refusal is an HTTP 403 rather than a client-side dial error.
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Get returned %d despite dial control refusal", resp.StatusCode)
		}
	}
}

func mustAuthURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

// TestAuthRedirectPolicyPinsSchemeAndHost is the N-01 regression at the
// CheckRedirect layer. A host-only comparison let a hostile origin send the
// client from https://target to http://target, where the injector would replay
// the bearer token in plaintext. Both the session client and the login client
// must pin the scheme as well as the host.
func TestAuthRedirectPolicyPinsSchemeAndHost(t *testing.T) {
	sess, err := NewAuthSession(AuthConfig{
		Type:        AuthHeader,
		HeaderName:  "Authorization",
		HeaderValue: "Bearer SUPERSECRET",
	}, time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}

	// The dial-controlled clone is swapped into crawlers and scanners; it must
	// inherit the same CheckRedirect policy, not just the credential injector.
	controlled := sess.ClientWithDialControl(func(network, address string, c syscall.RawConn) error {
		return nil
	})
	clients := map[string]*http.Client{
		"session":         sess.Client(),
		"login":           sess.authClient,
		"dial-controlled": controlled,
	}
	cases := []struct {
		name, via, target string
		wantErr           error
	}{
		{"https to http on the same host is refused", "https://target.example/start", "http://target.example/leak", http.ErrUseLastResponse},
		{"http to https on the same host is refused", "http://target.example/start", "https://target.example/leak", http.ErrUseLastResponse},
		{"https to https on the same host is allowed", "https://target.example/start", "https://target.example/next", nil},
		{"http to http on the same host is allowed", "http://target.example/start", "http://target.example/next", nil},
		{"a foreign host is refused", "https://target.example/start", "http://other.example/leak", http.ErrUseLastResponse},
	}

	for clientName, client := range clients {
		for _, tc := range cases {
			t.Run(clientName+"/"+tc.name, func(t *testing.T) {
				if client.CheckRedirect == nil {
					t.Fatal("client has no CheckRedirect policy")
				}
				req := &http.Request{URL: mustAuthURL(t, tc.target)}
				via := []*http.Request{{URL: mustAuthURL(t, tc.via)}}
				err := client.CheckRedirect(req, via)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("CheckRedirect = %v, want the redirect to be allowed", err)
					}
				} else if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CheckRedirect = %v, want %v", err, tc.wantErr)
				}
			})
		}
	}
}

// peekConn exposes the byte a dualSchemeListener sniffed to both http.Servers.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// channelListener lets two http.Servers share one TCP port: one serves TLS,
// the other serves plaintext, selected per connection by the first byte.
type channelListener struct {
	ch   chan net.Conn
	addr net.Addr
	once sync.Once
}

func (l *channelListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *channelListener) Close() error {
	l.once.Do(func() { close(l.ch) })
	return nil
}

func (l *channelListener) Addr() net.Addr { return l.addr }

// writeTestTLSCert writes a self-signed loopback certificate for ServeTLS.
func writeTestTLSCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestAuthCredentialNotSentOnPlaintextDowngrade is an end-to-end N-01 check.
// A real TLS endpoint on one TCP port redirects to http:// on that exact same
// host:port, served by a plaintext server. The credential must stop at the
// 302 response and never reach the plaintext listener.
func TestAuthCredentialNotSentOnPlaintextDowngrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCh := make(chan net.Conn, 8)
	plainCh := make(chan net.Conn, 8)
	tlsLn := &channelListener{ch: tlsCh, addr: ln.Addr()}
	plainLn := &channelListener{ch: plainCh, addr: ln.Addr()}
	done := make(chan struct{})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(c)
			first, err := br.Peek(1)
			if err != nil {
				_ = c.Close()
				continue
			}
			dst := plainCh
			if first[0] == 0x16 { // TLS handshake record
				dst = tlsCh
			}
			wrapped := &peekConn{Conn: c, r: br}
			select {
			case dst <- wrapped:
			case <-done:
				_ = c.Close()
				return
			}
		}
	}()

	var hits int32
	var leak atomicString
	plainSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		syncAtomicAdd(&hits, 1)
		leak.set(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	})}
	tlsSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/leak", http.StatusFound)
	})}
	certFile, keyFile := writeTestTLSCert(t)
	go func() { _ = plainSrv.Serve(plainLn) }()
	go func() { _ = tlsSrv.ServeTLS(tlsLn, certFile, keyFile) }()
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
		_ = plainSrv.Close()
		_ = tlsSrv.Close()
	})

	sess, err := NewAuthSession(AuthConfig{
		Type:        AuthHeader,
		HeaderName:  "Authorization",
		HeaderValue: "Bearer SUPERSECRET",
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewAuthSession: %v", err)
	}
	// Trust only this test's self-signed certificate; the redirect policy and
	// the production injection chain stay untouched.
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test-only self-signed cert
	sess.Client().Transport.(*headerInjector).base = base

	resp, err := sess.Client().Get("https://" + ln.Addr().String() + "/start")
	if err != nil {
		t.Fatalf("GET over TLS: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the 302 to be surfaced", resp.StatusCode)
	}
	if n := syncAtomicLoad(&hits); n != 0 {
		t.Fatalf("plaintext listener was contacted %d time(s); credential = %q", n, leak.get())
	}
	if got := leak.get(); got != "" {
		t.Fatalf("bearer token reached plaintext listener: %q", got)
	}
}
