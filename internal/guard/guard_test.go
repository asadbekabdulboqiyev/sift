package guard

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowedIP(t *testing.T) {
	allowed := []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00::1", "::ffff:10.0.0.1"}
	blocked := []string{"8.8.8.8", "2001:4860:4860::8888", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0", "fe80::1", "::ffff:8.8.8.8"}
	for _, s := range allowed {
		if ip, err := netip.ParseAddr(s); err != nil || !AllowedIP(ip) {
			t.Errorf("AllowedIP(%s) = false", s)
		}
	}
	for _, s := range blocked {
		if ip, err := netip.ParseAddr(s); err != nil || AllowedIP(ip) {
			t.Errorf("AllowedIP(%s) = true", s)
		}
	}
	if AllowedIP(netip.Addr{}) {
		t.Error("AllowedIP(invalid) = true")
	}
}

// useTempAudit points the audit trail at a temp file for one test and restores
// the previous setting afterwards.
func useTempAudit(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit", "airgap.jsonl")
	SetAuditPath(path)
	t.Cleanup(func() { SetAuditPath("") })
	return path
}

func readAudit(t *testing.T, path string) []Event {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var out []Event
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func TestCheckAddr(t *testing.T) {
	audit := useTempAudit(t)

	if err := CheckAddr("tcp", "127.0.0.1:8080"); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	if err := CheckAddr("tcp", "10.0.0.5:443"); err != nil {
		t.Fatalf("RFC1918 refused: %v", err)
	}

	for _, addr := range []string{"8.8.8.8:53", "169.254.169.254:80", "[2001:4860:4860::8888]:443"} {
		err := CheckAddr("tcp", addr)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("CheckAddr(%s) = %v, want ErrBlocked", addr, err)
		}
	}

	events := readAudit(t, audit)
	if len(events) != 3 {
		t.Fatalf("audit has %d events, want 3", len(events))
	}
	for _, ev := range events {
		if ev.Event != "airgap.block" || ev.Address == "" || ev.Time == "" {
			t.Errorf("incomplete audit event: %+v", ev)
		}
	}
}

func TestControlHonorsEnabled(t *testing.T) {
	useTempAudit(t)
	SetEnabled(false)
	t.Cleanup(func() { SetEnabled(false) })
	if err := Control("tcp", "8.8.8.8:53", nil); err != nil {
		t.Fatalf("disabled guard blocked a dial: %v", err)
	}
	SetEnabled(true)
	if err := Control("tcp", "8.8.8.8:53", nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("enabled guard allowed a public dial: %v", err)
	}
	if err := Control("tcp", "192.168.1.10:443", nil); err != nil {
		t.Fatalf("enabled guard blocked a private dial: %v", err)
	}
}

func TestFromEnv(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "yes": true, "on": true, "0": false, "": false, "no": false} {
		t.Setenv("SIFT_AIR_GAPPED", v)
		if got := FromEnv(); got != want {
			t.Errorf("FromEnv(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestCheckURL(t *testing.T) {
	useTempAudit(t)
	if err := CheckURL("http://127.0.0.1:9999/path"); err != nil {
		t.Fatalf("loopback URL refused: %v", err)
	}
	if err := CheckURL("https://192.168.10.2/"); err != nil {
		t.Fatalf("RFC1918 URL refused: %v", err)
	}
	if err := CheckURL("http://8.8.8.8/"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("public URL = %v, want ErrBlocked", err)
	}
	// Unresolvable names are refused (fail closed).
	if err := CheckURL("http://this-name-does-not-exist.invalid/"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("unresolvable URL = %v, want ErrBlocked", err)
	}
	if err := CheckURL("not a url"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("garbage URL = %v, want ErrBlocked", err)
	}
}

func TestInstallRestores(t *testing.T) {
	useTempAudit(t)
	prevResolver := net.DefaultResolver
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Skip("default transport is not *http.Transport")
	}
	prevDial := tr.DialContext

	restore := Install()
	if !Enabled() {
		t.Fatal("Install did not enable the guard")
	}
	if net.DefaultResolver == prevResolver {
		t.Fatal("Install did not replace the resolver")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "8.8.8.8:53"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("installed transport dialer allowed a public address: %v", err)
	}

	restore()
	if Enabled() {
		t.Fatal("restore did not disable the guard")
	}
	if net.DefaultResolver != prevResolver {
		t.Fatal("restore did not put the resolver back")
	}
	if tr.DialContext == nil && prevDial != nil {
		t.Fatal("restore did not put the dialer back")
	}
}

// TestCheckURLRefusalsAreAudited: a pre-flight refusal must leave the same
// trace as a dial-level one, otherwise a blocked target is invisible in the
// air-gap audit trail.
func TestCheckURLRefusalsAreAudited(t *testing.T) {
	path := useTempAudit(t)
	if err := CheckURL("http://8.8.8.8/"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("public URL = %v, want ErrBlocked", err)
	}
	if err := CheckURL("not a url"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("garbage URL = %v, want ErrBlocked", err)
	}
	events := readAudit(t, path)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2 (%+v)", len(events), events)
	}
	if events[0].Event != "airgap.block" || events[0].Address != "http://8.8.8.8/" || events[0].Network != "url" {
		t.Fatalf("first event = %+v", events[0])
	}
}
