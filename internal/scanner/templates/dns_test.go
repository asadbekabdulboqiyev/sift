package templates

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// fakeDNS answers from fixed data and records what was queried.
type fakeDNS struct {
	ips   []net.IP
	cname string
	mx    []*net.MX
	ns    []*net.NS
	txt   []string
	srv   []*net.SRV
	ptr   []string
	calls []string
}

func (f *fakeDNS) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	f.calls = append(f.calls, "A "+host)
	return f.ips, nil
}
func (f *fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	f.calls = append(f.calls, "CNAME "+host)
	return f.cname, nil
}
func (f *fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.calls = append(f.calls, "MX "+name)
	return f.mx, nil
}
func (f *fakeDNS) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	f.calls = append(f.calls, "NS "+name)
	return f.ns, nil
}
func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.calls = append(f.calls, "TXT "+name)
	return f.txt, nil
}
func (f *fakeDNS) LookupSRV(_ context.Context, _, _, name string) (string, []*net.SRV, error) {
	f.calls = append(f.calls, "SRV "+name)
	return "", f.srv, nil
}
func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls = append(f.calls, "PTR "+addr)
	return f.ptr, nil
}

func withFakeDNS(t *testing.T, f *fakeDNS) {
	t.Helper()
	old := dnsClient
	dnsClient = f
	t.Cleanup(func() { dnsClient = old })
}

func dnsBase(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// lookupDNS renders answers in dig-like form and refuses names outside the
// authorized target before touching the resolver.
func TestLookupDNS(t *testing.T) {
	f := &fakeDNS{
		ips:   []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
		cname: "example.com",
		mx:    []*net.MX{{Host: "mail.example.com", Pref: 10}},
		ns:    []*net.NS{{Host: "ns1.example.com"}},
		txt:   []string{"v=spf1 -all"},
		srv:   []*net.SRV{{Target: "sip.example.com", Port: 5060, Priority: 10, Weight: 5}},
		ptr:   []string{"example.com"},
	}
	withFakeDNS(t, f)
	gate := testGuard(t, false)
	base := dnsBase(t, "http://example.com")

	cases := []struct {
		name, typ, want string
	}{
		{"example.com", "A", "example.com.\tIN\tA\t93.184.216.34"},
		{"example.com", "AAAA", "example.com.\tIN\tAAAA\t2606:2800:220:1:248:1893:25c8:1946"},
		{"example.com", "CNAME", "example.com.\tIN\tCNAME\texample.com."},
		{"example.com", "MX", "example.com.\tIN\tMX\t10 mail.example.com."},
		{"example.com", "NS", "example.com.\tIN\tNS\tns1.example.com."},
		{"example.com", "TXT", `example.com.	IN	TXT	"v=spf1 -all"`},
		{"example.com", "SRV", "example.com.\tIN\tSRV\t10 5 5060 sip.example.com."},
		{"127.0.0.1", "PTR", "127.0.0.1.\tIN\tPTR\texample.com."},
	}
	for _, tc := range cases {
		cbase := base
		if tc.typ == "PTR" {
			cbase = dnsBase(t, "http://127.0.0.1")
		}
		got, err := lookupDNS(context.Background(), gate, cbase, tc.name, tc.typ)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.name, tc.typ, err)
		}
		if got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.name, tc.typ, got, tc.want)
		}
	}

	if _, err := lookupDNS(context.Background(), gate, base, "evil.example.net", "A"); err == nil || !strings.Contains(err.Error(), "outside the authorized target") {
		t.Fatalf("foreign name error = %v, want out-of-target refusal", err)
	}
	if _, err := lookupDNS(context.Background(), gate, base, "example.com", "SOA"); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("SOA error = %v, want unsupported-type refusal", err)
	}
}

// A DNS probe is still gated: an unauthorized target never reaches the
// resolver, and dry-run sends nothing.
func TestLookupDNSGate(t *testing.T) {
	f := &fakeDNS{txt: []string{"x"}}
	withFakeDNS(t, f)
	restricted, err := scanner.NewGuard(scanner.GuardConfig{
		Allow: []string{"allowed.example"}, RPS: 100, MaxRequests: 10, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lookupDNS(context.Background(), restricted, dnsBase(t, "http://other.example"), "other.example", "TXT"); !errors.Is(err, core.ErrOutOfScope) {
		t.Fatalf("unauthorized target error = %v, want ErrOutOfScope", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("resolver was called for an unauthorized target: %v", f.calls)
	}

	dry := testGuard(t, true)
	if _, err := lookupDNS(context.Background(), dry, dnsBase(t, "http://example.com"), "example.com", "TXT"); !errors.Is(err, core.ErrDryRun) {
		t.Fatalf("dry-run error = %v, want ErrDryRun", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("resolver was called in dry-run: %v", f.calls)
	}
}

// A Nuclei dns block lowers onto a dns-protocol Request and runs end to end.
func TestNucleiDNSBlockRuns(t *testing.T) {
	f := &fakeDNS{txt: []string{"v=spf1 include:_spf.example.com -all"}}
	withFakeDNS(t, f)

	tmpl, err := Parse([]byte(`
id: dns-spf-probe
info:
  name: SPF record present
  severity: info
dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=spf1"]
`))
	if err != nil {
		t.Fatalf("Parse dns template: %v", err)
	}
	if len(tmpl.Requests) != 1 || tmpl.Requests[0].Protocol != "dns" || tmpl.Requests[0].DNSRecordType != "TXT" {
		t.Fatalf("lowered request = %+v, want one dns/TXT request", tmpl.Requests)
	}
	findings, errs := Run(context.Background(), "http://example.com", testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	if len(f.calls) != 1 || f.calls[0] != "TXT example.com" {
		t.Fatalf("resolver calls = %v, want one TXT example.com", f.calls)
	}
}
