package scanner

// sslscan_test.go covers the chain/identity diagnostics added to the SSL
// analyzer. Real trust anchors are never dialed here: the tests use a local
// httptest TLS server with its self-signed certificate.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
)

func TestSSLScanDiagnosesSelfSignedChain(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "https://")

	AllowInsecureSSLForTarget(srv.URL) // authorized lab opt-out for the handshake
	res := ScanSSLWithOptions(context.Background(), hostPort, nil, SSLDefaultOptions())
	if res.Cipher == "" || res.Version == "" {
		t.Fatalf("handshake did not complete: %+v", res)
	}
	if res.ChainLength < 1 {
		t.Errorf("chain length = %d, want >= 1", res.ChainLength)
	}
	if res.DaysLeft <= 0 {
		t.Errorf("days left = %d, want > 0 for a fresh certificate", res.DaysLeft)
	}
	if res.Valid {
		t.Error("self-signed, untrusted certificate reported as valid")
	}
	joined := strings.Join(res.Issues, "; ")
	if !strings.Contains(joined, "self-signed") {
		t.Errorf("issues = %q, want a self-signed note", joined)
	}
	if !strings.Contains(joined, "does not match") && !strings.Contains(joined, "not trusted") && !strings.Contains(joined, "unknown authority") {
		t.Errorf("issues = %q, want a trust/identity note", joined)
	}
}

// TLSVersionSupport enumerates accepted protocol versions and refuses to
// connect when the dial control rejects the peer.
func TestTLSVersionSupport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "https://")

	got := TLSVersionSupport(context.Background(), hostPort, nil)
	if len(got) != 4 {
		t.Fatalf("versions = %v, want all four labelled", got)
	}
	if !got["TLS 1.2"] {
		t.Errorf("TLS 1.2 not detected as supported: %v", got)
	}
	if got["TLS 1.0"] || got["TLS 1.1"] {
		t.Errorf("legacy TLS reported as supported by a modern server: %v", got)
	}

	refused := TLSVersionSupport(context.Background(), hostPort, func(network, address string, c syscall.RawConn) error {
		return fmt.Errorf("refused by policy")
	})
	for name, ok := range refused {
		if ok {
			t.Errorf("%s supported despite a refusing dial control", name)
		}
	}
}
