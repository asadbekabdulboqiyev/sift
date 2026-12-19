package engine

// transport_mtls_test.go proves the banking transport settings (mTLS + OAuth2)
// reach every engine path and never bypass the dial guard.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/httpclient"
)

// ── minimal PKI for mTLS tests ───────────────────────────────────────────

type testPKI struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sift-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (p *testPKI) issue(t *testing.T, cn string, isServer bool, ips []net.IP) (certPEM, keyPEM []byte, cert tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usage,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, cert
}

// writeFile is a tiny helper that keeps the tests above readable.
func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func steadyScenario(url string, users int) *config.Scenario {
	return &config.Scenario{
		Name:    "transport",
		Profile: config.Profile{Type: config.ProfileSteady, Users: users, Duration: 1, Timeout: 5},
		Steps:   []config.Step{{Name: "health", Method: "GET", URL: url}},
	}
}

func runEngine(t *testing.T, eng *Engine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := eng.Run(ctx, RunOptions{Quiet: true}); err != nil {
		t.Fatalf("run: %v", err)
	}
}

// TestMTLSReachesEveryEnginePath runs one scenario with pre-warm and per-user
// sessions enabled against a server that requires a client certificate. All
// three paths (main transport, pre-warm ring, session clients) must complete
// TLS handshakes carrying the client certificate.
func TestMTLSReachesEveryEnginePath(t *testing.T) {
	pki := newTestPKI(t)
	serverCertPEM, serverKeyPEM, serverCert := pki.issue(t, "server", true, []net.IP{net.ParseIP("127.0.0.1")})
	clientCertPEM, clientKeyPEM, _ := pki.issue(t, "client", false, nil)
	_ = serverCertPEM
	_ = serverKeyPEM

	var mtlsRequests, mtlsHeads atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mtlsRequests.Add(1)
			if r.Method == http.MethodHead {
				mtlsHeads.Add(1)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	clientPool := x509.NewCertPool()
	if !clientPool.AppendCertsFromPEM(pki.pem) {
		t.Fatal("client pool")
	}
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	caFile := writeFile(t, dir, "ca.pem", pki.pem)
	certFile := writeFile(t, dir, "client.pem", clientCertPEM)
	keyFile := writeFile(t, dir, "client-key.pem", clientKeyPEM)

	sc := steadyScenario(srv.URL, 2)
	sc.PreWarm = true
	sc.PreWarmConnections = 2
	eng, err := NewWithTransport(sc, nil, httpclient.Config{
		TLS: httpclient.TLSConfig{CertFile: certFile, KeyFile: keyFile, CAFile: caFile},
	})
	if err != nil {
		t.Fatal(err)
	}
	runEngine(t, eng)

	if got := mtlsRequests.Load(); got == 0 {
		t.Fatal("server saw no requests with a client certificate")
	}
	// The pre-warm ring issues HEAD requests on its own transports; a HEAD
	// that presented the client certificate proves the material reached it.
	// (The ring itself is closed when Run returns, so it cannot be inspected
	// afterwards.)
	if mtlsHeads.Load() == 0 {
		t.Fatal("pre-warm handshakes presented no client certificate")
	}
	// Session clients share the OAuth2-aware round tripper (same TLS config).
	if len(eng.jarClients) > 0 && eng.jarClients[0] != nil && eng.jarClients[0].Transport != eng.clientRT {
		t.Fatal("session client bypasses the unified round tripper")
	}
}

// TestOAuth2SingleFlightRefreshReplaysUnderConcurrency: several virtual users
// hit a 401 at once; exactly one token refresh may happen and every request is
// replayed with the fresh token.
func TestOAuth2SingleFlightRefreshReplaysUnderConcurrency(t *testing.T) {
	var tokenCalls atomic.Int64
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		time.Sleep(50 * time.Millisecond) // widen the race window
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "fresh", "token_type": "bearer"})
	}))
	defer tokenSrv.Close()

	var okRequests atomic.Int64
	resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		okRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer resource.Close()

	sc := steadyScenario(resource.URL, 4)
	eng, err := NewWithTransport(sc, nil, httpclient.Config{OAuth2: &httpclient.OAuth2Config{
		TokenURL:     tokenSrv.URL,
		ClientID:     "sift-test",
		AccessToken:  "stale",
		RefreshToken: "refresh-secret",
	}})
	if err != nil {
		t.Fatal(err)
	}
	runEngine(t, eng)

	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token endpoint calls = %d, want exactly 1 (single-flight)", got)
	}
	if okRequests.Load() == 0 {
		t.Fatal("no request was replayed with the refreshed token")
	}
}

// TestOAuth2RefreshHonorsGuard proves the token-refresh connection runs through
// the same DialGuard as every other request: an enabled air-gap rule (or a
// tripped circuit breaker) refuses it before any network I/O.
func TestOAuth2RefreshHonorsGuard(t *testing.T) {
	prevAudit := guard.AuditPath()
	guard.SetAuditPath(filepath.Join(t.TempDir(), "airgap-audit.jsonl"))
	t.Cleanup(func() { guard.SetAuditPath(prevAudit) })

	newGuardedEngine := func(t *testing.T, resourceURL, tokenURL string, blocked *atomic.Int64) *Engine {
		t.Helper()
		control := func(network, address string, _ syscall.RawConn) error {
			err := guard.DialGuard(network, address)
			if err != nil {
				blocked.Add(1)
			}
			return err
		}
		sc := steadyScenario(resourceURL, 2)
		eng, err := NewWithTransport(sc, control, httpclient.Config{OAuth2: &httpclient.OAuth2Config{
			TokenURL:     tokenURL,
			ClientID:     "sift-test",
			AccessToken:  "stale",
			RefreshToken: "refresh-secret",
		}})
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}
	always401 := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }

	t.Run("air-gap", func(t *testing.T) {
		prev := guard.Enabled()
		guard.SetEnabled(true)
		t.Cleanup(func() { guard.SetEnabled(prev) })

		resource := httptest.NewServer(http.HandlerFunc(always401))
		defer resource.Close()
		var blocked atomic.Int64
		// TEST-NET-3 is public: the air-gap rule must refuse the dial.
		eng := newGuardedEngine(t, resource.URL, "http://203.0.113.1:9/token", &blocked)
		runEngine(t, eng)
		if blocked.Load() == 0 {
			t.Fatal("air-gap did not block the token refresh dial")
		}
	})

	t.Run("circuit-breaker", func(t *testing.T) {
		guard.SetCircuit(nil)
		c := guard.NewCircuit(guard.CircuitConfig{Threshold: 0.5, Window: time.Minute, MinSamples: 1})
		guard.SetCircuit(c)
		t.Cleanup(func() { guard.SetCircuit(nil) })

		var tripped atomic.Bool
		resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tripped.CompareAndSwap(false, true) {
				c.Trip("test trip")
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer resource.Close()
		var blocked atomic.Int64
		eng := newGuardedEngine(t, resource.URL, "http://127.0.0.1:9/token", &blocked)
		runEngine(t, eng)
		if blocked.Load() == 0 {
			t.Fatal("open circuit did not block the token refresh dial")
		}
	})
}

// TestTransportSummaryRedactsSecrets keeps the only transport renderer safe:
// no token, no PKCS#12 password, no key path.
func TestTransportSummaryRedactsSecrets(t *testing.T) {
	cfg := httpclient.Config{
		TLS: httpclient.TLSConfig{
			P12File:     "/secret/client.p12",
			P12Password: "p12-super-secret",
			CAFile:      "/secret/ca.pem",
		},
		OAuth2: &httpclient.OAuth2Config{
			TokenURL:     "https://idp.example/token",
			ClientID:     "sift",
			RefreshToken: "refresh-super-secret",
		},
	}
	got := cfg.Summary()
	for _, secret := range []string{"p12-super-secret", "refresh-super-secret", "client.p12"} {
		if strings.Contains(got, secret) {
			t.Fatalf("summary leaks %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("summary does not mark the redaction: %s", got)
	}
}
