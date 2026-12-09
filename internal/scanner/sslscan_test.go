package scanner

// sslscan_test.go covers the chain/identity diagnostics added to the SSL
// analyzer. Real trust anchors are never dialed here: the tests use a local
// httptest TLS server with its self-signed certificate.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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
