package shield

// upstream_tls_test.go - the upstream TLS policy: https upstreams are
// supported, a private CA pins them, and verification is only skipped behind
// the explicit flag.

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tlsUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Secure", "1")
		_, _ = io.WriteString(w, "secure-upstream")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeCertPEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "upstream-ca.pem")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigureUpstreamTLS(t *testing.T) {
	srv := tlsUpstream(t)
	caPath := writeCertPEM(t, srv.Certificate())

	t.Run("untrusted upstream fails by default", func(t *testing.T) {
		tr := &http.Transport{}
		if err := ConfigureUpstreamTLS(tr, "", false); err != nil {
			t.Fatal(err)
		}
		cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		res, err := cli.Get(srv.URL)
		if err == nil {
			res.Body.Close()
			t.Fatal("a self-signed upstream was trusted without a CA")
		}
	})

	t.Run("pinned CA verifies", func(t *testing.T) {
		tr := &http.Transport{}
		if err := ConfigureUpstreamTLS(tr, caPath, false); err != nil {
			t.Fatal(err)
		}
		cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		res, err := cli.Get(srv.URL)
		if err != nil {
			t.Fatalf("pinned CA did not verify the upstream: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.TLS == nil || res.TLS.Version < 0x0303 {
			t.Fatalf("status=%d tls=%v, want 200 over TLS >= 1.2", res.StatusCode, res.TLS)
		}
	})

	t.Run("explicit insecure flag", func(t *testing.T) {
		tr := &http.Transport{}
		if err := ConfigureUpstreamTLS(tr, "", true); err != nil {
			t.Fatal(err)
		}
		cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		res, err := cli.Get(srv.URL)
		if err != nil {
			t.Fatalf("insecure flag did not reach the upstream: %v", err)
		}
		res.Body.Close()
	})

	t.Run("bad CA input", func(t *testing.T) {
		tr := &http.Transport{}
		if err := ConfigureUpstreamTLS(tr, filepath.Join(t.TempDir(), "missing.pem"), false); err == nil {
			t.Fatal("a missing CA file was accepted")
		}
		notPEM := filepath.Join(t.TempDir(), "garbage.pem")
		if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ConfigureUpstreamTLS(&http.Transport{}, notPEM, false); err == nil {
			t.Fatal("a CA file without certificates was accepted")
		}
	})
}

// TestGatewayHTTPSUpstream proves the gateway proxies to an https upstream end
// to end when its client trusts the private CA.
func TestGatewayHTTPSUpstream(t *testing.T) {
	srv := tlsUpstream(t)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{}
	if err := ConfigureUpstreamTLS(tr, writeCertPEM(t, srv.Certificate()), false); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{Upstream: u, Client: &http.Client{Transport: tr, Timeout: 5 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	req := httptest.NewRequest(http.MethodGet, "/secure", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "secure-upstream" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if rec.Header().Get("X-Secure") != "1" {
		t.Fatal("upstream header was not relayed")
	}
}
