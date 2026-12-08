package engine

// HTTP/3 step dispatch: a type:http3 step must load-test over QUIC/UDP
// against a real local H3 server and record clean telemetry.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	qhttp3 "github.com/quic-go/quic-go/http3"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func startH3EngineServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	var hits atomic.Int64
	srv := &qhttp3.Server{
		Addr: fmt.Sprintf("127.0.0.1:%d", port),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, "hello-h3")
		}),
	}
	go func() { _ = srv.ListenAndServeTLS(certFile, keyFile) }()
	t.Cleanup(func() { _ = srv.Close() })
	return fmt.Sprintf("https://127.0.0.1:%d", port), &hits
}

func TestEngineHTTP3Step(t *testing.T) {
	base, hits := startH3EngineServer(t)

	sc := &config.Scenario{
		Name:    "h3",
		Profile: config.Profile{Type: config.ProfileSteady, Users: 3, Duration: 1, Timeout: 5, InsecureSkipVerify: true},
		Steps: []config.Step{
			{Name: "h3", Type: "http3", Method: "GET", URL: base + "/hello"},
		},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tel, err := eng.Run(ctx, RunOptions{Out: io.Discard, Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	if tel.TotalRequests() == 0 {
		t.Fatal("no HTTP/3 requests were recorded")
	}
	if tel.TotalErrors() != 0 {
		t.Errorf("errors = %d, want 0: %v", tel.TotalErrors(), tel.Errors())
	}
	if hits.Load() == 0 {
		t.Error("H3 server received no requests")
	}
	if len(tel.Steps) != 1 {
		t.Fatalf("steps = %d, want 1", len(tel.Steps))
	}
	if code, ok := tel.Steps[0].StatusCodes()[200]; !ok || code == 0 {
		t.Error("h3 step has no 200 responses")
	}
}
