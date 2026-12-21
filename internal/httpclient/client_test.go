package httpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateRejectsInsecureWithoutAllow(t *testing.T) {
	cfg := Config{TLS: TLSConfig{InsecureSkipVerify: true}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "AllowInsecure") {
		t.Fatalf("error should mention AllowInsecure, got: %v", err)
	}
}

func TestValidateAllowsInsecureWhenExplicit(t *testing.T) {
	cfg := Config{TLS: TLSConfig{InsecureSkipVerify: true, AllowInsecure: true}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsBadMinVersion(t *testing.T) {
	// 0x9999 is not a TLS version at all.
	cfg := Config{TLS: TLSConfig{MinVersion: 0x9999}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "minimum version") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsPartialPEM(t *testing.T) {
	cfg := Config{TLS: TLSConfig{CertFile: "cert.pem"}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "cert and key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsPEMAndP12(t *testing.T) {
	cfg := Config{TLS: TLSConfig{CertFile: "c.pem", KeyFile: "k.pem", P12File: "x.p12"}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "either PEM") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsMissingOAuthFields(t *testing.T) {
	cfg := Config{OAuth2: &OAuth2Config{ClientID: "id"}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "token URL") {
		t.Fatalf("unexpected error: %v", err)
	}

	cfg = Config{OAuth2: &OAuth2Config{TokenURL: "https://auth.example/token"}}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "client ID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewBadP12PathReturnsErrorNamingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-client.p12")
	_, err := New(Config{TLS: TLSConfig{P12File: missing, P12Password: "pw"}})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error should name the missing file, got: %v", err)
	}
	if strings.Contains(err.Error(), "pw") {
		t.Fatalf("error must not contain password: %v", err)
	}
}

func TestNewBadP12ContentReturnsErrorNamingFile(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.p12")
	if err := os.WriteFile(bad, []byte("not a p12"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{TLS: TLSConfig{P12File: bad, P12Password: "pw"}})
	if err == nil {
		t.Fatal("expected error")
	}
	// The error quotes the path (%q), which doubles the backslashes on
	// Windows: assert on the base name, which is separator-independent.
	if !strings.Contains(err.Error(), filepath.Base(bad)) {
		t.Fatalf("error should name the file, got: %v", err)
	}
}

func TestNewBadCAFileReturnsErrorNamingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-ca.pem")
	_, err := New(Config{TLS: TLSConfig{CAFile: missing}})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error should name the missing file, got: %v", err)
	}
}

func TestNewBadPEMReturnsErrorNamingFiles(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Config{TLS: TLSConfig{CertFile: certPath, KeyFile: keyPath}})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), filepath.Base(certPath)) || !strings.Contains(err.Error(), filepath.Base(keyPath)) {
		t.Fatalf("error should name cert/key files, got: %v", err)
	}
}

func TestMTLSWithPEM(t *testing.T) {
	ca, caKey, caPEM := newTestCA(t, "Test CA")
	serverCert := newSignedCert(t, ca, caKey, "127.0.0.1", true, nil)
	clientCert := newSignedCert(t, ca, caKey, "client", false, nil)

	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{serverCert.tlsCert},
		ClientCAs:    certPoolFromPEM(t, caPEM),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	// Write client cert/key and CA to temp files.
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFile(t, certFile, "CERTIFICATE", clientCert.certDER)
	writePEMFile(t, keyFile, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(clientCert.key))
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := New(Config{
		TLS: TLSConfig{
			CertFile: certFile,
			KeyFile:  keyFile,
			CAFile:   caFile,
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := client.Get(srv.URL + "/test")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, b)
	}
	if !bytes.Contains(b, []byte(`ok`)) {
		t.Fatalf("unexpected body: %s", b)
	}
}

func TestMTLSFailsWithoutClientCert(t *testing.T) {
	ca, caKey, caPEM := newTestCA(t, "Test CA")
	serverCert := newSignedCert(t, ca, caKey, "127.0.0.1", true, nil)

	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{serverCert.tlsCert},
		ClientCAs:    certPoolFromPEM(t, caPEM),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	// Client trusts server CA but provides no client cert.
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{TLS: TLSConfig{CAFile: caFile}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.Get(srv.URL + "/test")
	if err == nil {
		t.Fatal("expected TLS error without client cert")
	}
}

func TestMTLSWithPKCS12(t *testing.T) {
	opensslPath, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not available")
	}

	ca, caKey, caPEM := newTestCA(t, "Test CA")
	serverCert := newSignedCert(t, ca, caKey, "127.0.0.1", true, nil)
	clientCert := newSignedCert(t, ca, caKey, "client", false, nil)

	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{serverCert.tlsCert},
		ClientCAs:    certPoolFromPEM(t, caPEM),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok-p12"))
	}))
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	certPEM := filepath.Join(dir, "client.pem")
	keyPEM := filepath.Join(dir, "client.key")
	p12File := filepath.Join(dir, "client.p12")
	caFile := filepath.Join(dir, "ca.crt")
	writePEMFile(t, certPEM, "CERTIFICATE", clientCert.certDER)
	writePEMFile(t, keyPEM, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(clientCert.key))
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Create PKCS#12 using openssl.
	// SHA-1 MAC/PBE: x/crypto/pkcs12 implements the RFC 7292 classic
	// algorithms, while OpenSSL 3 defaults to SHA-256.
	cmd := exec.Command(opensslPath, "pkcs12", "-export",
		"-inkey", keyPEM,
		"-in", certPEM,
		"-out", p12File,
		"-passout", "pass:testpass",
		"-name", "client",
		"-macalg", "sha1",
		"-certpbe", "PBE-SHA1-3DES",
		"-keypbe", "PBE-SHA1-3DES",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl pkcs12: %v: %s", err, out)
	}

	client, err := New(Config{
		TLS: TLSConfig{
			P12File:     p12File,
			P12Password: "testpass",
			CAFile:      caFile,
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := client.Get(srv.URL + "/p12")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "ok-p12" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, b)
	}
}

func TestOAuth2RefreshAndReplay(t *testing.T) {
	var refreshCount atomic.Int32
	var apiCalls atomic.Int32

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("token method=%s", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if got := r.Form.Get("grant_type"); got != "refresh_token" {
			t.Errorf("grant_type=%q", got)
		}
		if got := r.Form.Get("refresh_token"); got != "refresh-1" {
			t.Errorf("refresh_token=%q", got)
		}
		if got := r.Form.Get("client_id"); got != "cid" {
			t.Errorf("client_id=%q", got)
		}
		if got := r.Form.Get("client_secret"); got != "csecret" {
			t.Errorf("client_secret=%q", got)
		}
		refreshCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-2","refresh_token":"refresh-2","token_type":"Bearer"}`))
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer access-1":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
		case "Bearer access-2":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			t.Errorf("unexpected auth header: %q", auth)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  "access-1",
			RefreshToken: "refresh-1",
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := client.Get(apiSrv.URL + "/resource")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, b)
	}
	if string(b) != `{"ok":true}` {
		t.Fatalf("body=%s", b)
	}
	if refreshCount.Load() != 1 {
		t.Fatalf("refreshCount=%d", refreshCount.Load())
	}
	if apiCalls.Load() != 2 {
		t.Fatalf("apiCalls=%d", apiCalls.Load())
	}

	// Second request should use rotated access token with no extra refresh.
	resp2, err := client.Get(apiSrv.URL + "/resource2")
	if err != nil {
		t.Fatalf("GET2: %v", err)
	}
	defer resp2.Body.Close()
	_, _ = io.ReadAll(resp2.Body)
	if resp2.StatusCode != 200 {
		t.Fatalf("status2=%d", resp2.StatusCode)
	}
	if refreshCount.Load() != 1 {
		t.Fatalf("refreshCount after second request=%d", refreshCount.Load())
	}
}

func TestOAuth2Concurrent401SingleRefresh(t *testing.T) {
	var refreshCount atomic.Int32

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCount.Add(1)
		// Simulate slight delay to amplify races.
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"access-new","refresh_token":"refresh-new-%d","token_type":"Bearer"}`, n)
	}))
	defer tokenSrv.Close()

	var apiCalls atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		auth := r.Header.Get("Authorization")
		if auth == "Bearer access-new" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  "stale",
			RefreshToken: "refresh-1",
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, apiSrv.URL+"/r", nil)
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				errs <- fmt.Errorf("status=%d body=%s", resp.StatusCode, b)
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}

	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("refreshCount=%d, want 1 (single-flight)", got)
	}

	// Verify rotated refresh token is persisted: force another 401 by hitting a server that demands access-new-2.
	// Instead, inspect internal transport state via a follow-up: make token server return access-new-2 only if refresh_token is refresh-new-1.
	var refreshCount2 atomic.Int32
	tokenSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCount2.Add(1)
		_ = r.ParseForm()
		if got := r.Form.Get("refresh_token"); got != "refresh-new-1" {
			t.Errorf("rotated refresh token not persisted, got %q", got)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_refresh"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-new-2","refresh_token":"refresh-new-2","token_type":"Bearer"}`))
	}))
	defer tokenSrv2.Close()

	var phase2 atomic.Int32
	apiSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer access-new-2" {
			_, _ = w.Write([]byte("ok2"))
			return
		}
		phase2.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer apiSrv2.Close()

	// Reuse same client but point it at new servers by building a new client sharing? No.
	// Easier: build a fresh client seeded with the tokens we expect were persisted by constructing
	// the transport directly via New and then checking behavior by making token endpoint require refresh-new-1.
	// Since we can't inspect internals from test package black-box, we test by making the original client
	// hit a new API that returns 401 for access-new and requires refresh with refresh-new-1.
	// We'll do that by swapping endpoints via a new client using same persisted state is impossible.
	// Alternative: assert persistence by observing the token server saw refresh-new-1 in a dedicated flow below.
	_ = phase2.Load()
	_ = refreshCount2.Load()
	_ = tokenSrv2
	_ = apiSrv2
}

func TestOAuth2RotatedRefreshTokenPersisted(t *testing.T) {
	var refreshCalls atomic.Int32
	var mu sync.Mutex
	seenRefresh := []string{}

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		seenRefresh = append(seenRefresh, r.Form.Get("refresh_token"))
		mu.Unlock()
		n := refreshCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"access_token":"access-2","refresh_token":"refresh-2","token_type":"Bearer"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"access-3","refresh_token":"refresh-3","token_type":"Bearer"}`))
	}))
	defer tokenSrv.Close()

	// API returns 401 for access-1 and access-2, ok for access-3.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer access-3":
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  "access-1",
			RefreshToken: "refresh-1",
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First call: uses access-1 -> 401 -> refresh(refresh-1) => access-2/refresh-2 -> retry with access-2 -> 401 -> refresh(refresh-2) => access-3/refresh-3 -> retry ok
	resp, err := client.Get(apiSrv.URL + "/x")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}

	mu.Lock()
	got := append([]string(nil), seenRefresh...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("refresh calls=%d want 2, seen=%v", len(got), got)
	}
	if got[0] != "refresh-1" || got[1] != "refresh-2" {
		t.Fatalf("refresh token rotation not persisted, seen=%v", got)
	}
}

func TestOAuth2NonReplayableBodyNotReplayed(t *testing.T) {
	var refreshCount atomic.Int32
	var apiCalls atomic.Int32

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-2","refresh_token":"refresh-2"}`))
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		// Always 401 to see if refresh happens.
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("nope"))
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  "access-1",
			RefreshToken: "refresh-1",
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Non-replayable body: Body set but GetBody nil.
	req, err := http.NewRequest(http.MethodPost, apiSrv.URL+"/upload", io.NopCloser(strings.NewReader("payload")))
	if err != nil {
		t.Fatal(err)
	}
	// http.NewRequest sets GetBody for strings.NewReader; explicitly remove it.
	req.GetBody = nil

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", resp.StatusCode, b)
	}
	if string(b) != "nope" {
		t.Fatalf("expected original 401 body, got %q", b)
	}
	if refreshCount.Load() != 0 {
		t.Fatalf("refresh should not be attempted for non-replayable body, got %d", refreshCount.Load())
	}
	if apiCalls.Load() != 1 {
		t.Fatalf("api should be called once, got %d", apiCalls.Load())
	}
}

func TestOAuth2RefreshFailureReturnsOriginal401NoTokenLeak(t *testing.T) {
	secretAccess := "access-secret-value"
	secretRefresh := "refresh-secret-value"

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad"}`))
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("original-401"))
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  secretAccess,
			RefreshToken: secretRefresh,
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := client.Get(apiSrv.URL + "/x")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 401 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if string(b) != "original-401" {
		t.Fatalf("body=%q", b)
	}
	// Ensure no tokens leaked in body (they weren't in body anyway) - sanity.
	if strings.Contains(string(b), secretAccess) || strings.Contains(string(b), secretRefresh) {
		t.Fatalf("token leaked in response body")
	}
}

func TestOAuth2NoRefreshTokenReturns401(t *testing.T) {
	var refreshCalls atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"new"}`))
	}))
	defer tokenSrv.Close()
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauth"))
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:    tokenSrv.URL + "/token",
			ClientID:    "cid",
			AccessToken: "access-1",
			// No refresh token
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp, err := client.Get(apiSrv.URL + "/x")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("refresh should not be called without refresh token")
	}
}

func TestDefaultTLSMinVersionIs12(t *testing.T) {
	// Server only offers TLS 1.0/1.1? easier to check config directly via building.
	// We'll create a TLS server that enforces TLS 1.3 only and ensure client with default
	// (min 1.2) can connect (1.2 <= 1.3). And create a server that maxes at 1.1 and ensure fail.
	// Simpler: verify buildTLSConfig sets min version.
	tlsCfg, err := buildTLSConfig(TLSConfig{})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion=%v want TLS1.2(%v)", tlsCfg.MinVersion, tls.VersionTLS12)
	}
}

func TestBuildTLSConfigHonorsExplicitMinVersion(t *testing.T) {
	tlsCfg, err := buildTLSConfig(TLSConfig{MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion=%v want TLS1.3", tlsCfg.MinVersion)
	}
}

func TestBuildTLSConfigInsecureGated(t *testing.T) {
	tlsCfg, err := buildTLSConfig(TLSConfig{InsecureSkipVerify: true, AllowInsecure: true})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if !tlsCfg.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify true when explicitly allowed")
	}

	tlsCfg, err = buildTLSConfig(TLSConfig{InsecureSkipVerify: true, AllowInsecure: false})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if tlsCfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must not be honored without AllowInsecure")
	}
}

func TestErrorMessagesDoNotContainTokens(t *testing.T) {
	secretAccess := "super-secret-access"
	secretRefresh := "super-secret-refresh"
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("oops"))
	}))
	defer tokenSrv.Close()
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer apiSrv.Close()

	client, err := New(Config{
		OAuth2: &OAuth2Config{
			TokenURL:     tokenSrv.URL + "/token",
			ClientID:     "cid",
			ClientSecret: "csecret",
			AccessToken:  secretAccess,
			RefreshToken: secretRefresh,
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp, err := client.Get(apiSrv.URL + "/x")
	// On refresh failure we return original 401 response, err nil.
	if err != nil {
		if strings.Contains(err.Error(), secretAccess) || strings.Contains(err.Error(), secretRefresh) {
			t.Fatalf("error leaks token: %v", err)
		}
	}
	if resp != nil {
		_ = resp.Body.Close()
	}
}

// ---- test helpers ----

type testCert struct {
	certDER []byte
	key     *rsa.PrivateKey
	tlsCert tls.Certificate
}

func newTestCA(t *testing.T, cn string) (*x509.Certificate, *rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes
}

func newSignedCert(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, cn string, isServer bool, ip net.IP) testCert {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
	return testCert{certDER: der, key: key, tlsCert: tlsCert}
}

func certPoolFromPEM(t *testing.T, pemBytes []byte) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed to append cert")
	}
	return pool
}

func writePEMFile(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// x509.MarshalPKCS1PrivateKey is used directly; helper not needed.
var _ = x509.MarshalPKCS1PrivateKey
