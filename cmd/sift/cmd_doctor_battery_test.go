package main

// cmd_doctor_battery_test.go - pins the doctor probes' parsing helpers: no
// credential may leak into a report, and every probe reports latency honestly.

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestEndpointHostPortStripsCredentialsAndDefaults: the display address never
// carries userinfo, http defaults to 80 and other schemes to the given port.
func TestEndpointHostPortStripsCredentialsAndDefaults(t *testing.T) {
	addr, display, err := endpointHostPort("https://user:pass@db.example.com/v1", "8200")
	if err != nil {
		t.Fatalf("endpointHostPort: %v", err)
	}
	if addr != "db.example.com:8200" || display != addr {
		t.Errorf("addr = %q, display = %q", addr, display)
	}
	if strings.Contains(display, "user") || strings.Contains(display, "pass") {
		t.Errorf("credentials leaked into %q", display)
	}

	if addr, _, _ := mustEndpoint(t, "http://db.example.com", "8200"); addr != "db.example.com:80" {
		t.Errorf("http default = %q, want port 80", addr)
	}
	if addr, _, _ := mustEndpoint(t, "db.example.com:5432", "8200"); addr != "db.example.com:5432" {
		t.Errorf("explicit port = %q", addr)
	}
	if addr, _, _ := mustEndpoint(t, "db.example.com", "8200"); addr != "db.example.com:8200" {
		t.Errorf("bare host = %q", addr)
	}
	if _, _, err := endpointHostPort("   ", "8200"); err == nil {
		t.Error("an empty address was accepted")
	}
	if _, _, err := endpointHostPort("https://", "8200"); err == nil {
		t.Error("a URL without a host was accepted")
	}
}

func mustEndpoint(t *testing.T, raw, def string) (string, string, error) {
	t.Helper()
	addr, display, err := endpointHostPort(raw, def)
	if err != nil {
		t.Fatalf("endpointHostPort(%q): %v", raw, err)
	}
	return addr, display, err
}

// TestRedactURLDropsUserinfoQueryAndFragment: what is printed can be pasted
// into a report, so credentials, query and fragment are removed.
func TestRedactURLDropsUserinfoQueryAndFragment(t *testing.T) {
	cases := map[string]string{
		"https://user:pass@example.com/path?q=1#frag": "https://example.com/path",
		"https://example.com/":                        "https://example.com",
		"https://example.com/a/b":                     "https://example.com/a/b",
		"://bad":                                      "<invalid-url>",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestLatencyMSClampsNonPositive: a failed probe must report 0 ms, never a
// negative or NaN number in the report.
func TestLatencyMSClampsNonPositive(t *testing.T) {
	if got := latencyMS(0); got != 0 {
		t.Errorf("latencyMS(0) = %v", got)
	}
	if got := latencyMS(-time.Second); got != 0 {
		t.Errorf("latencyMS(-1s) = %v", got)
	}
	if got := latencyMS(1500 * time.Microsecond); got != 1.5 {
		t.Errorf("latencyMS(1.5ms) = %v", got)
	}
}

// TestHTTPHealthStatusReportsCodeAndError: a reachable endpoint returns its
// real status code; a refused one returns no code and an error.
func TestHTTPHealthStatusReportsCodeAndError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	url := srv.URL
	code, lat, err := httpHealthStatus(url, time.Second)
	if err != nil || code != http.StatusNoContent || lat < 0 {
		t.Errorf("httpHealthStatus = %d, %v, %v", code, lat, err)
	}
	srv.Close()
	code, _, err = httpHealthStatus(url, 300*time.Millisecond)
	if err == nil || code != 0 {
		t.Errorf("a closed endpoint = %d, %v; want 0 and an error", code, err)
	}
}

// TestDialLatencyConnectsAndReportsRefusal: an open listener gives a latency
// and no error; a closed one gives an error.
func TestDialLatencyConnectsAndReportsRefusal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if lat, err := dialLatency("tcp", addr, time.Second); err != nil || lat < 0 {
		t.Errorf("dialLatency(open) = %v, %v", lat, err)
	}
	_ = ln.Close()
	if _, err := dialLatency("tcp", addr, 300*time.Millisecond); err == nil {
		t.Error("dialLatency(closed) succeeded")
	}
}

// TestPostgresAddrFromDSNRedactsCredentials: both DSN forms yield host:port
// with a 5432 default, and the returned strings never contain a password.
func TestPostgresAddrFromDSNRedactsCredentials(t *testing.T) {
	addr, redacted, err := postgresAddrFromDSN("postgres://user:secret@db.example.com:6543/app?sslmode=require")
	if err != nil || addr != "db.example.com:6543" {
		t.Fatalf("url form = %q, %q, %v", addr, redacted, err)
	}
	if strings.Contains(redacted, "secret") || strings.Contains(redacted, "user") {
		t.Errorf("credentials leaked into %q", redacted)
	}

	addr, redacted, err = postgresAddrFromDSN("host=db.internal port=6000 user=sift password=hunter2 dbname=app")
	if err != nil || addr != "db.internal:6000" {
		t.Fatalf("keyword form = %q, %q, %v", addr, redacted, err)
	}
	if strings.Contains(redacted, "hunter2") {
		t.Errorf("password leaked into %q", redacted)
	}

	if addr, _, err := postgresAddrFromDSN("host=db.internal user=sift"); err != nil || addr != "db.internal:5432" {
		t.Errorf("default port = %q, %v", addr, err)
	}
	if _, _, err := postgresAddrFromDSN("postgres:///db"); err == nil {
		t.Error("a DSN without a host was accepted")
	}
}
