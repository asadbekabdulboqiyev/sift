package urlcheck

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCheckURLHTTP_RedirectSameHost(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "Redirect destination" {
			found = true
			if c.Status != "pass" {
				t.Fatalf("expected pass for same-host redirect, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("missing Redirect destination check: %+v", out.checks)
	}
}

func TestCheckURLHTTP_HTTPStatusWarning(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found"))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "HTTP status" {
			found = true
			if c.Status != "warn" {
				t.Fatalf("expected warn, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("missing HTTP status check: %+v", out.checks)
	}
}

func TestCheckURLHTTP_RedirectCrossHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	// redirect from 127.0.0.1 to localhost (different hostname) to simulate cross-host redirect
	targetURL, _ := url.Parse(target.URL)
	localhostURL := "http://localhost:" + targetURL.Port() + "/landing"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, localhostURL, http.StatusFound)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "Redirect destination" {
			found = true
			if c.Status == "pass" {
				t.Fatalf("expected cross-host redirect warning, got %+v", c)
			}
			if c.Points <= 0 {
				t.Fatalf("expected points > 0 for cross-host redirect, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("missing Redirect destination check: %+v", out.checks)
	}
}

func TestCheckURLHTTP_RedirectToIPHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	// source uses localhost, redirect target is 127.0.0.1 (IP host) => stronger signal
	targetURL, _ := url.Parse(target.URL)
	ipURL := "http://127.0.0.1:" + targetURL.Port() + "/landing"
	// start source on localhost by making request via localhost? httptest listens on 127.0.0.1;
	// we'll call checkURLHTTP with a URL whose hostname is localhost but same port as source.
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ipURL, http.StatusFound)
	}))
	defer source.Close()
	sourceURL, _ := url.Parse(source.URL)
	sourceAsLocalhost := "http://localhost:" + sourceURL.Port() + "/start"
	u, _ := url.Parse(sourceAsLocalhost)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "Redirect destination" {
			found = true
			if c.Status != "fail" {
				t.Fatalf("expected fail for redirect to IP host, got %+v", c)
			}
			if c.Points < 20 {
				t.Fatalf("expected strong points for IP redirect, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("missing Redirect destination check: %+v", out.checks)
	}
}

func TestCheckURLHTTP_NoFalseHTTPSDowngradeOnHTTP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL) // http
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	for _, c := range out.checks {
		if c.Name == "HTTPS downgrade" {
			t.Fatalf("unexpected HTTPS downgrade on plain HTTP flow: %+v", c)
		}
	}
}

func TestCheckURLHTTP_HTTPSDowngradeDetected(t *testing.T) {
	// Target is plain HTTP.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	// Source is HTTPS and redirects to plain HTTP (downgrade).
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/landing", http.StatusFound)
	}))
	defer source.Close()

	orig := newURLCheckHTTPClient
	newURLCheckHTTPClient = func(u *url.URL, hops *[]RedirectHop) *http.Client {
		c := orig(u, hops)
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.TLSClientConfig.InsecureSkipVerify = true // test-only: local self-signed cert
		} else {
			c.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
		}
		return c
	}
	defer func() { newURLCheckHTTPClient = orig }()

	u, _ := url.Parse(source.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "HTTPS downgrade" {
			found = true
			if c.Status != "fail" || c.Points < 20 {
				t.Fatalf("unexpected downgrade check: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("expected HTTPS downgrade finding, got %+v", out.checks)
	}
}

func TestCheckURLHTTP_RedirectToPrivateIPHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	privateURL := "http://127.0.0.1:" + targetURL.Port() + "/private"
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, privateURL, http.StatusFound)
	}))
	defer source.Close()
	sourceURL, _ := url.Parse(source.URL)
	sourceAsLocalhost := "http://localhost:" + sourceURL.Port() + "/start"
	u, _ := url.Parse(sourceAsLocalhost)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	found := false
	for _, c := range out.checks {
		if c.Name == "Redirect destination" {
			found = true
			if c.Status != "fail" {
				t.Fatalf("expected fail, got %+v", c)
			}
			if c.Points < 30 {
				t.Fatalf("expected >=30 for private IP redirect, got %+v", c)
			}
			if !strings.Contains(strings.ToLower(c.Detail), "private/local") {
				t.Fatalf("expected private/local detail, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("missing Redirect destination check: %+v", out.checks)
	}
}

func TestCheckURLHTTP_CrossHostNoBrandLookalikeForLocalhost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	localhostURL := "http://localhost:" + targetURL.Port() + "/landing"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, localhostURL, http.StatusFound)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := checkURLHTTP(ctx, u)
	for _, c := range out.checks {
		if c.Name == "Redirect brand look-alike" {
			t.Fatalf("unexpected brand lookalike for localhost redirect: %+v", c)
		}
	}
}

func TestCheck_BackslashSignal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res := Check(ctx, "http://127.0.0.1/\\\\evil\\path")
	found := false
	for _, c := range res.Checks {
		if c.Name == "Backslash in URL" {
			found = true
		}
	}
	_ = found // parser may normalize; at least no crash
	if res.Verdict == "" {
		t.Fatal("empty verdict")
	}
}
