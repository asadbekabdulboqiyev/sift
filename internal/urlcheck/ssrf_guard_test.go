package urlcheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// TestMain enables the loopback opt-in for the whole suite: existing tests
// legitimately use httptest servers on 127.0.0.1. The SSRF tests below
// turn the guard back on explicitly. Production default remains false
// (allowPrivateURLCheckTargets zero value).
func TestMain(m *testing.M) {
	allowPrivateURLCheckTargets = true
	os.Exit(m.Run())
}

func withSSRFGuardOn(t *testing.T) {
	t.Helper()
	allowPrivateURLCheckTargets = false
	t.Cleanup(func() { allowPrivateURLCheckTargets = true })
}

func TestBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1",
		"169.254.169.254", // cloud metadata
		"100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %s", s)
		}
		if !blockedDialIP(ip) {
			t.Errorf("blockedDialIP(%s) = false, want true", s)
		}
	}
	allowed := []string{"93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, s := range allowed {
		if blockedDialIP(net.ParseIP(s)) {
			t.Errorf("blockedDialIP(%s) = true, want false (public)", s)
		}
	}
}

// TestSSRFGuardBlocksLoopbackBeforeDial proves enforcement end-to-end:
// with the guard on, checkURLHTTP must refuse a loopback target without
// the target ever seeing a request.
func TestSSRFGuardBlocksLoopbackBeforeDial(t *testing.T) {
	withSSRFGuardOn(t)
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL) // http://127.0.0.1:<port>
	if err != nil {
		t.Fatal(err)
	}
	out := checkURLHTTP(context.Background(), u)
	if hits.Load() != 0 {
		t.Fatalf("server received %d request(s); dial guard must block before connecting", hits.Load())
	}
	joined := ""
	for _, c := range out.checks {
		joined += c.Detail + " "
	}
	if !strings.Contains(joined, "blocked") && !strings.Contains(strings.ToLower(joined), "could not be reached") {
		t.Fatalf("expected a blocked/unreachable outcome, got checks: %+v", out.checks)
	}
}

// TestSSRFGuardBlocksMetadataLiteral proves the cloud-metadata address is
// refused at the dial layer without any network traffic.
func TestSSRFGuardBlocksMetadataLiteral(t *testing.T) {
	withSSRFGuardOn(t)
	conn, err := ssrfSafeDialContext(context.Background(), "tcp", "169.254.169.254:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial to 169.254.169.254 succeeded; want blocked error")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("error = %v, want blocked non-public target", err)
	}
}

// TestSSRFGuardBlocksLocalhostName proves hostname resolution is checked,
// not just IP literals (localhost resolves to loopback).
func TestSSRFGuardBlocksLocalhostName(t *testing.T) {
	withSSRFGuardOn(t)
	conn, err := ssrfSafeDialContext(context.Background(), "tcp", "localhost:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial to localhost succeeded; want blocked error")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("error = %v, want blocked (resolves to non-public)", err)
	}
}
