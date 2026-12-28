package templates

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// dnsLookup is the subset of net.Resolver a DNS probe needs. It is an
// interface so answer formatting can be tested without real DNS traffic.
type dnsLookup interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

type systemDNS struct{}

func (systemDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

func (systemDNS) LookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

func (systemDNS) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return net.DefaultResolver.LookupMX(ctx, name)
}

func (systemDNS) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return net.DefaultResolver.LookupNS(ctx, name)
}

func (systemDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (systemDNS) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	return net.DefaultResolver.LookupSRV(ctx, service, proto, name)
}

func (systemDNS) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, addr)
}

// dnsClient is swapped in tests; production always uses the system resolver.
var dnsClient dnsLookup = systemDNS{}

// lookupDNS authorizes one DNS lookup against the target, resolves name with
// the requested record type and renders the answers in dig-like presentation
// format (`owner.\tIN\tTYPE\tvalue`), so the word, regex and DSL matchers
// written for Nuclei DNS templates see familiar text.
//
// Authorization: the target host must pass the guard's scope/budget/rate
// policy, and the queried name must be the target itself or a name under it.
// A template therefore cannot use DNS to probe third-party domains.
func lookupDNS(ctx context.Context, gate *scanner.Guard, base *url.URL, name, recordType string) (string, error) {
	host := base.Hostname()
	if err := gate.AuthorizeDNS(ctx, host); err != nil {
		return "", err
	}
	if !dnsNameUnderHost(host, name) {
		return "", fmt.Errorf("dns name %q is outside the authorized target %q", name, host)
	}
	typ := strings.ToUpper(strings.TrimSpace(recordType))
	if typ == "" {
		typ = "A"
	}
	owner := strings.TrimSuffix(name, ".")
	fq := func(s string) string {
		if s == "" || strings.HasSuffix(s, ".") {
			return s
		}
		return s + "."
	}
	var lines []string
	add := func(t, v string) { lines = append(lines, fmt.Sprintf("%s.\tIN\t%s\t%s", owner, t, v)) }

	r := dnsClient
	// notFound empties the answer for NXDOMAIN/no-record: a missing name is a
	// non-match for positive matchers, not an execution error (Nuclei
	// behaves the same). Real resolver/network failures still surface.
	notFound := func(err error) (string, error) {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return "", nil
		}
		return "", err
	}
	switch typ {
	case "A", "AAAA":
		ips, err := r.LookupIP(ctx, "ip", name)
		if err != nil {
			return notFound(err)
		}
		for _, ip := range ips {
			if typ == "A" && ip.To4() != nil {
				add("A", ip.String())
			}
			if typ == "AAAA" && ip.To4() == nil {
				add("AAAA", ip.String())
			}
		}
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return notFound(err)
		}
		add("CNAME", fq(c))
	case "MX":
		records, err := r.LookupMX(ctx, name)
		if err != nil {
			return notFound(err)
		}
		for _, m := range records {
			add("MX", fmt.Sprintf("%d %s", m.Pref, fq(m.Host)))
		}
	case "NS":
		records, err := r.LookupNS(ctx, name)
		if err != nil {
			return notFound(err)
		}
		for _, ns := range records {
			add("NS", fq(ns.Host))
		}
	case "TXT":
		records, err := r.LookupTXT(ctx, name)
		if err != nil {
			return notFound(err)
		}
		for _, txt := range records {
			add("TXT", strconv.Quote(txt))
		}
	case "SRV":
		_, records, err := r.LookupSRV(ctx, "", "", name)
		if err != nil {
			return notFound(err)
		}
		for _, s := range records {
			add("SRV", fmt.Sprintf("%d %d %d %s", s.Priority, s.Weight, s.Port, fq(s.Target)))
		}
	case "PTR":
		records, err := r.LookupAddr(ctx, name)
		if err != nil {
			return notFound(err)
		}
		for _, ptr := range records {
			add("PTR", fq(ptr))
		}
	default:
		return "", fmt.Errorf("dns record type %q is not supported (A, AAAA, CNAME, MX, NS, TXT, SRV, PTR)", typ)
	}
	return strings.Join(lines, "\n"), nil
}

// dnsNameUnderHost reports whether name is host itself or a name under it
// (case-insensitive, trailing dots ignored). This keeps DNS probes on the
// authorized target while still allowing derived names such as
// _acme-challenge.example.com or a reverse-lookup form.
func dnsNameUnderHost(host, name string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if h == "" || n == "" {
		return false
	}
	return n == h || strings.HasSuffix(n, "."+h)
}
