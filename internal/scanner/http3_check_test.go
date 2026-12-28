package scanner

// Tests for the HTTP/3 (QUIC) check wired into the passive scanner.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/http3"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// TestHTTP3FindingBattery pins the result-to-finding mapping over 100
// combinations: a successful handshake always wins (info), a bare Alt-Svc
// claim is the low-severity mismatch, and anything else is silent.
func TestHTTP3FindingBattery(t *testing.T) {
	errs := []string{"", "timeout", "connection refused", "handshake failed"}
	lat := []time.Duration{0, time.Millisecond, 250 * time.Millisecond}
	for i := 0; i < 100; i++ {
		res := &http3.ProbeResult{
			Host:        "example.test",
			Port:        443,
			AltSvcH3:    i%2 == 0,
			H3Reachable: i%3 == 0,
			Negotiated:  []string{"", "h3"}[i%2],
			Error:       errs[i%len(errs)],
			H3Latency:   lat[i%len(lat)],
		}
		name, title, sev, ok := http3Finding(res)
		switch {
		case res.H3Reachable:
			if !ok || sev != "info" || name != "http3-reachable" || !strings.Contains(title, "supported") {
				t.Fatalf("case %d: reachable -> (%q, %q, %q, %t)", i, name, title, sev, ok)
			}
		case res.AltSvcH3:
			if !ok || sev != "low" || name != "http3-altsvc-mismatch" || !strings.Contains(title, "Alt-Svc") {
				t.Fatalf("case %d: alt-svc only -> (%q, %q, %q, %t)", i, name, title, sev, ok)
			}
		default:
			if ok || name != "" || title != "" || sev != "" {
				t.Fatalf("case %d: silent -> (%q, %q, %q, %t)", i, name, title, sev, ok)
			}
		}
	}
	if _, _, _, ok := http3Finding(nil); ok {
		t.Fatal("nil result produced a finding")
	}
}

// TestHTTP3CheckGates pins every precondition: the check only dials when it is
// enabled, HTTPS, authorized by a Guard with a dial hook, not dry-run and in
// budget. Each refusal is either silent or a note, never a finding.
func TestHTTP3CheckGates(t *testing.T) {
	control := func(network, address string, c syscall.RawConn) error { return nil }
	httpsBase := "https://127.0.0.1:1/"

	run := func(t *testing.T, base string, req core.Requester, opts PassiveOptions, before func(*Guard)) (int, int) {
		t.Helper()
		ps, err := NewPassiveScanner(base, req, opts)
		if err != nil {
			t.Fatalf("NewPassiveScanner: %v", err)
		}
		if g, ok := req.(*Guard); ok && before != nil {
			before(g)
		}
		acc := passiveNewFindingSet()
		ps.checkHTTP3(context.Background(), acc, nil, nil)
		findings := acc.materialize(func(prefix string) string { return prefix + "-1" })
		return len(findings), len(ps.Notes())
	}

	t.Run("disabled", func(t *testing.T) {
		g := mustGuard(t, GuardConfig{AllowAll: true, DialControl: control})
		if f, n := run(t, httpsBase, g, PassiveOptions{}, nil); f != 0 || n != 0 {
			t.Fatalf("findings=%d notes=%d, want 0/0", f, n)
		}
	})
	t.Run("http target", func(t *testing.T) {
		g := mustGuard(t, GuardConfig{AllowAll: true, DialControl: control})
		if f, n := run(t, "http://127.0.0.1:1/", g, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 0 {
			t.Fatalf("findings=%d notes=%d, want 0/0", f, n)
		}
	})
	t.Run("no dial hook", func(t *testing.T) {
		g := mustGuard(t, GuardConfig{AllowAll: true})
		if f, n := run(t, httpsBase, g, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 1 {
			t.Fatalf("findings=%d notes=%d, want 0/1", f, n)
		}
	})
	t.Run("dry run", func(t *testing.T) {
		g := mustGuard(t, GuardConfig{AllowAll: true, DialControl: control, DryRun: true})
		if f, n := run(t, httpsBase, g, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 0 {
			t.Fatalf("findings=%d notes=%d, want 0/0", f, n)
		}
	})
	t.Run("budget exhausted", func(t *testing.T) {
		g := mustGuard(t, GuardConfig{AllowAll: true, DialControl: control, MaxRequests: 1})
		if f, n := run(t, httpsBase, g, PassiveOptions{HTTP3: true}, func(g *Guard) {
			if !g.reserveBudget() {
				t.Fatal("could not consume the single budget token")
			}
		}); f != 0 || n != 1 {
			t.Fatalf("findings=%d notes=%d, want 0/1", f, n)
		}
	})
	t.Run("not a guard", func(t *testing.T) {
		if f, n := run(t, httpsBase, &plainRequester{}, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 1 {
			t.Fatalf("findings=%d notes=%d, want 0/1 (the skip is explained, not silent)", f, n)
		}
	})
	t.Run("path scope refuses root", func(t *testing.T) {
		// The probe fetches GET /, so an allowlist scoped to /api must refuse
		// it even though the configured base path is inside the scope.
		g := mustGuard(t, GuardConfig{Allow: []string{"127.0.0.1 /api"}, DialControl: control})
		if f, n := run(t, "https://127.0.0.1:1/api", g, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 1 {
			t.Fatalf("findings=%d notes=%d, want 0/1", f, n)
		}
	})
	t.Run("egress proxy configured", func(t *testing.T) {
		proxyURL, err := url.Parse("http://127.0.0.1:8080")
		if err != nil {
			t.Fatalf("parse proxy url: %v", err)
		}
		g := mustGuard(t, GuardConfig{
			AllowAll:    true,
			DialControl: control,
			Proxy:       func(*http.Request) (*url.URL, error) { return proxyURL, nil },
		})
		if f, n := run(t, httpsBase, g, PassiveOptions{HTTP3: true}, nil); f != 0 || n != 1 {
			t.Fatalf("findings=%d notes=%d, want 0/1 (raw QUIC must not bypass the proxy)", f, n)
		}
	})
}

// plainRequester is a core.Requester that is not a Guard.
type plainRequester struct{}

func (*plainRequester) Check(context.Context, string, string, bool) error { return nil }
func (*plainRequester) Do(*http.Request) (*http.Response, error)          { return nil, http.ErrNotSupported }

// TestHTTP3AltSvcThroughGuard runs the real probe against a TLS test server
// that advertises h3: the Alt-Svc leg must go through the Guard's dial hook,
// and the (unreachable) QUIC leg must turn the advertisement into the
// mismatch finding instead of a false "supported".
func TestHTTP3AltSvcThroughGuard(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=60`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("split %q: %v", srv.URL, err)
	}
	wantAddr := net.JoinHostPort(host, portStr)

	var mu sync.Mutex
	var seen []string
	control := func(network, address string, c syscall.RawConn) error {
		mu.Lock()
		seen = append(seen, network+" "+address)
		mu.Unlock()
		return nil
	}
	g := mustGuard(t, GuardConfig{AllowAll: true, DialControl: control, InsecureSkipVerify: true})
	ps, err := NewPassiveScanner(srv.URL+"/", g, PassiveOptions{HTTP3: true})
	if err != nil {
		t.Fatalf("NewPassiveScanner: %v", err)
	}

	acc := passiveNewFindingSet()
	ps.checkHTTP3(context.Background(), acc, nil, nil)
	findings := acc.materialize(func(prefix string) string { return prefix + "-1" })
	if len(findings) != 1 {
		t.Fatalf("findings = %d (%+v), notes = %+v", len(findings), findings, ps.Notes())
	}
	if findings[0].Severity != "low" || !strings.Contains(findings[0].Title, "Alt-Svc") {
		t.Fatalf("finding = %+v, want the Alt-Svc mismatch", findings[0])
	}
	if got := g.Stats().RequestsSent; got != 2 {
		// 2 = the root probe reservation + the advertised-port (443) QUIC
		// leg reservation: the retargeted dial goes through Guard.Check
		// and budget like every other probe.
		t.Fatalf("Guard RequestsSent = %d, want 2 (both probe legs must go through Guard accounting)", got)
	}
	if !strings.Contains(findings[0].Evidence, "advertises h3: true") {
		t.Fatalf("evidence did not record the advertisement: %s", findings[0].Evidence)
	}

	mu.Lock()
	defer mu.Unlock()
	sawTCP := false
	for _, s := range seen {
		if strings.HasPrefix(s, "tcp") && strings.HasSuffix(s, " "+wantAddr) {
			sawTCP = true
		}
	}
	if !sawTCP {
		t.Fatalf("dial hook saw %v, want a tcp dial to %s", seen, wantAddr)
	}
}

// TestHTTP3RefusalClassification pins that a gate refusal is recognised as
// ours (a note), never as a target finding.
func TestHTTP3RefusalClassification(t *testing.T) {
	refusals := []string{
		"http3: refusing QUIC dial to 169.254.169.254: authz: refusing private ip",
		"AUTHZ: not authorized for host",
	}
	for _, e := range refusals {
		if !http3Refusal(e) {
			t.Errorf("http3Refusal(%q) = false, want true", e)
		}
	}
	transport := []string{
		"context deadline exceeded",
		"dial udp 127.0.0.1:443: connect: connection refused",
		"timeout: no recent network activity",
		"",
	}
	for _, e := range transport {
		if http3Refusal(e) {
			t.Errorf("http3Refusal(%q) = true, want false", e)
		}
	}
}

// TestPassiveOnCheckHookReportsFamilies pins the live-progress hook: every
// check family reports in as it runs, so a UI can show what a scan is doing
// instead of going silent until it finishes.
func TestPassiveOnCheckHookReportsFamilies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var names []string
	g := mustGuard(t, GuardConfig{AllowAll: true})
	ps, err := NewPassiveScanner(srv.URL+"/", g, PassiveOptions{
		OnCheck: func(name string) { names = append(names, name) },
	})
	if err != nil {
		t.Fatalf("NewPassiveScanner: %v", err)
	}
	_ = ps.ScanAll(context.Background())
	if len(names) < 5 {
		t.Fatalf("OnCheck reported %d families (%v), want the whole catalog", len(names), names)
	}
	found := false
	for _, n := range names {
		if n == "jwt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("OnCheck names %v do not include jwt", names)
	}
}
