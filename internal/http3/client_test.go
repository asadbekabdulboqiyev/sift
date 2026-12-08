package http3

// Tests for LoadTransport: real HTTP/3 round trips against a local QUIC
// server, through the same checked-dial path the probe uses.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	qhttp3 "github.com/quic-go/quic-go/http3"
)

// startH3TestServer serves "hello-h3" over HTTP/3 (QUIC/UDP) on loopback
// with a self-signed certificate, and returns the base URL plus a hit counter.
func startH3TestServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()

	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reserve a free UDP port, then hand it to the H3 server.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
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

func getWithRetry(t *testing.T, client *http.Client, url string) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rerr == nil && resp.StatusCode == http.StatusOK {
				return string(body)
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("GET %s never succeeded: %v", url, lastErr)
	return ""
}

func TestLoadTransportRoundTrip(t *testing.T) {
	base, hits := startH3TestServer(t)

	var seen []string
	control := func(network, address string, c syscall.RawConn) error {
		seen = append(seen, network+" "+address)
		return nil
	}
	client := &http.Client{Transport: LoadTransport(control, true), Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	for i := 0; i < 3; i++ {
		body := getWithRetry(t, client, base+"/hello")
		if body != "hello-h3" {
			t.Fatalf("body = %q, want hello-h3", body)
		}
	}
	if got := hits.Load(); got < 3 {
		t.Fatalf("server hits = %d, want >= 3", got)
	}
	if len(seen) == 0 {
		t.Fatal("dial control never consulted — load dials must be authorized")
	}
}

func TestLoadTransportControlDenial(t *testing.T) {
	base, _ := startH3TestServer(t)
	control := func(network, address string, c syscall.RawConn) error {
		return errors.New("test denial")
	}
	client := &http.Client{Transport: LoadTransport(control, true), Timeout: 3 * time.Second}
	_, err := client.Get(base + "/hello")
	if err == nil {
		t.Fatal("GET succeeded despite control denial")
	}
	if !strings.Contains(err.Error(), "refusing") && !strings.Contains(err.Error(), "test denial") {
		t.Fatalf("error = %v, want gate refusal", err)
	}
}

func TestLoadTransportNilControlUsesDefaultDial(t *testing.T) {
	base, _ := startH3TestServer(t)
	client := &http.Client{Transport: LoadTransport(nil, true), Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	if body := getWithRetry(t, client, base+"/hello"); body != "hello-h3" {
		t.Fatalf("body = %q, want hello-h3", body)
	}
}

// Ensure the TLS config shape matches what http3.Transport expects: ALPN h3.
func TestLoadTransportTLSConfig(t *testing.T) {
	lt, ok := LoadTransport(nil, true).(*loadTransport)
	if !ok {
		t.Fatalf("LoadTransport returned %T, want *loadTransport", LoadTransport(nil, true))
	}
	tr := lt.tr
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLSClientConfig = %+v, want InsecureSkipVerify true", tr.TLSClientConfig)
	}
	found := false
	for _, p := range tr.TLSClientConfig.NextProtos {
		if p == qhttp3.NextProtoH3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("NextProtos = %v, want h3 ALPN", tr.TLSClientConfig.NextProtos)
	}
	_ = tls.VersionTLS12
}

// TestLoadTransportCloseIdleConnectionsReleasesTracked pins the lifecycle:
// every dialed connection's transport+socket pair is tracked and released
// by CloseIdleConnections, and the transport keeps working afterwards.
func TestLoadTransportCloseIdleConnectionsReleasesTracked(t *testing.T) {
	base, _ := startH3TestServer(t)
	control := func(network, address string, c syscall.RawConn) error { return nil }
	lt := LoadTransport(control, true).(*loadTransport)
	client := &http.Client{Transport: lt, Timeout: 5 * time.Second}

	if body := getWithRetry(t, client, base+"/hello"); body != "hello-h3" {
		t.Fatalf("body = %q, want hello-h3", body)
	}
	lt.mu.Lock()
	tracked := len(lt.pairs)
	lt.mu.Unlock()
	if tracked == 0 {
		t.Fatal("no closers tracked after a successful dial — sockets would leak")
	}

	lt.CloseIdleConnections()
	lt.mu.Lock()
	remaining := len(lt.pairs)
	lt.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("closers after CloseIdleConnections = %d, want 0", remaining)
	}

	// The transport stays usable: the next request redials and re-tracks.
	if body := getWithRetry(t, client, base+"/hello"); body != "hello-h3" {
		t.Fatalf("body after close = %q, want hello-h3", body)
	}
	lt.CloseIdleConnections()
}

type fakeCloser struct{ closed atomic.Bool }

func (f *fakeCloser) Close() error { f.closed.Store(true); return nil }

// TestLoadTransportStaleGenerationClosesOnTrack pins the teardown race:
// a dial that started before CloseIdleConnections and completes after it
// must have its closers closed on arrival, not tracked into the next
// generation where nothing would ever release them.
func TestLoadTransportStaleGenerationClosesOnTrack(t *testing.T) {
	lt := &loadTransport{tr: &qhttp3.Transport{}}

	staleGen := lt.beginDial()
	lt.CloseIdleConnections() // generation advances past staleGen
	stale := &fakeCloser{}
	if _, ok := lt.track(staleGen, []io.Closer{stale}); ok {
		t.Fatal("stale-generation pair was tracked")
	}
	if !stale.closed.Load() {
		t.Fatal("stale-generation closers were not closed on arrival")
	}

	freshGen := lt.beginDial()
	fresh := &fakeCloser{}
	if _, ok := lt.track(freshGen, []io.Closer{fresh}); !ok {
		t.Fatal("fresh-generation pair was refused")
	}
	if fresh.closed.Load() {
		t.Fatal("fresh-generation closers closed early")
	}
	lt.CloseIdleConnections()
	if !fresh.closed.Load() {
		t.Fatal("fresh-generation closers not released by CloseIdleConnections")
	}
}
