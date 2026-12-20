package bankfleet

// probe_test.go - the live read-only probe: transport/header evidence is
// captured from the real response, probes run concurrently, and a registry
// order is preserved.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeCapturesTLSAndSecurityHeaders(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Sift-Shield-Id", "shld-abc")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	reg := []Service{{ID: "tls-svc", Name: "TLS", Endpoint: srv.URL}}
	sum := Audit(context.Background(), srv.Client(), reg)
	if sum.Audited != 1 || len(sum.Results) != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	res := sum.Results[0]
	if !res.Reachable || res.HTTPStatus != http.StatusOK {
		t.Fatalf("result = %+v", res)
	}
	if res.TLSVersion == "" || res.TLSCipher == "" {
		t.Fatalf("TLS evidence missing: version=%q cipher=%q", res.TLSVersion, res.TLSCipher)
	}
	if res.TLSVersion != "TLS 1.3" && res.TLSVersion != "TLS 1.2" {
		t.Fatalf("TLS version = %q", res.TLSVersion)
	}
	has := map[string]bool{}
	for _, h := range res.SecurityHeaders {
		has[h] = true
	}
	if !has["X-Content-Type-Options"] || !has["Strict-Transport-Security"] {
		t.Fatalf("present headers = %v", res.SecurityHeaders)
	}
	missing := map[string]bool{}
	for _, h := range res.MissingHeaders {
		missing[h] = true
	}
	if !missing["Content-Security-Policy"] || missing["Strict-Transport-Security"] {
		t.Fatalf("missing headers = %v", res.MissingHeaders)
	}
	if res.ShieldHeader != "shld-abc" {
		t.Fatalf("shield header = %q", res.ShieldHeader)
	}
	if res.Grade != "A" {
		t.Fatalf("grade = %q, want A for a clean body", res.Grade)
	}
}

func TestProbePlainHTTPHasNoTLSAndNoHSTSRequirement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	res := ProbeAll(context.Background(), nil, []Service{{ID: "plain", Name: "P", Endpoint: srv.URL}})[0]
	if res.TLSVersion != "" || res.TLSCipher != "" {
		t.Fatalf("plain http reported TLS: %+v", res)
	}
	for _, h := range res.MissingHeaders {
		if h == "Strict-Transport-Security" {
			t.Fatal("HSTS is required over plain http")
		}
	}
}

func TestProbeAllRunsConcurrentlyInRegistryOrder(t *testing.T) {
	const n = 3
	var arrived atomic.Int32
	all := make(chan struct{})
	var once sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if arrived.Add(1) == n {
			once.Do(func() { close(all) })
		}
		select {
		case <-all:
		case <-time.After(2 * time.Second):
			t.Error("probes did not run concurrently")
		}
		w.WriteHeader(http.StatusOK)
	})
	reg := make([]Service, 0, n)
	for i := 0; i < n; i++ {
		srv := httptest.NewServer(handler)
		defer srv.Close()
		reg = append(reg, Service{ID: fmt.Sprintf("svc-%d", i), Name: "S", Endpoint: srv.URL})
	}
	results := ProbeAll(context.Background(), nil, reg)
	if len(results) != n {
		t.Fatalf("results = %d, want %d", len(results), n)
	}
	for i, r := range results {
		if r.ServiceID != reg[i].ID {
			t.Fatalf("result %d = %q, want registry order %q", i, r.ServiceID, reg[i].ID)
		}
		if !r.Reachable {
			t.Fatalf("service %d unreachable: %+v", i, r)
		}
	}
}

func TestProbeDoesNotFollowRedirects(t *testing.T) {
	var reached int32
	spend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&reached, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer spend.Close()
	entry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, spend.URL+"/transfer", http.StatusTemporaryRedirect)
	}))
	defer entry.Close()

	res := ProbeAll(context.Background(), nil, []Service{{ID: "redirecting", Name: "R", Endpoint: entry.URL}})[0]
	if !res.Reachable || res.HTTPStatus != http.StatusTemporaryRedirect {
		t.Fatalf("result = %+v, want the 307 itself", res)
	}
	if atomic.LoadInt32(&reached) != 0 {
		t.Fatalf("the probe followed the redirect to %s", spend.URL)
	}
	if res.Grade != "" {
		t.Fatalf("a redirect body produced grade %q", res.Grade)
	}
}
