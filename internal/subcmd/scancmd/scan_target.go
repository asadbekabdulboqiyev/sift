package scancmd

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// scan_target.go - intrusive family selection and target/scope parsing.
// Everything here is pure: no dialing, no gate.

// ── intrusive families ──────────────────────────────────────────────────────

// intrusiveFamily is one --enable name and the IntrusiveOptions field it sets.
type intrusiveFamily struct {
	name  string
	apply func(*scanner.IntrusiveOptions)
}

var intrusiveFamilyList = []intrusiveFamily{
	{"crlf", func(o *scanner.IntrusiveOptions) { o.CRLFInjection = true }},
	{"boolean-sqli", func(o *scanner.IntrusiveOptions) { o.BooleanSQLi = true }},
	{"time-sqli", func(o *scanner.IntrusiveOptions) { o.TimeBasedSQLi = true }},
	{"path-traversal", func(o *scanner.IntrusiveOptions) { o.PathTraversal = true }},
	{"ssrf", func(o *scanner.IntrusiveOptions) { o.SSRFIndicators = true }},
	{"ssti", func(o *scanner.IntrusiveOptions) { o.SSTI = true }},
	{"command-injection", func(o *scanner.IntrusiveOptions) { o.CommandInjection = true }},
	{"xxe", func(o *scanner.IntrusiveOptions) { o.XXE = true }},
	{"ldap-injection", func(o *scanner.IntrusiveOptions) { o.LDAPInjection = true }},
	{"xpath-injection", func(o *scanner.IntrusiveOptions) { o.XPathInjection = true }},
	{"nosql-injection", func(o *scanner.IntrusiveOptions) { o.NoSQLInjection = true }},
	{"host-header-injection", func(o *scanner.IntrusiveOptions) { o.HostHeader = true }},
	{"write-methods", func(o *scanner.IntrusiveOptions) { o.WriteMethodProbes = true }},
}

// intrusiveFamilyNames returns the valid --enable values, in order.
func intrusiveFamilyNames() []string {
	names := make([]string, 0, len(intrusiveFamilyList))
	for _, f := range intrusiveFamilyList {
		names = append(names, f.name)
	}
	return names
}

// parseEnable maps --enable names onto IntrusiveOptions. An unknown name is a
// usage error: quietly ignoring it would run fewer probes than the operator
// asked for.
func parseEnable(names []string) (scanner.IntrusiveOptions, []string, error) {
	var opts scanner.IntrusiveOptions
	var enabled []string
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		matched := false
		for _, f := range intrusiveFamilyList {
			if f.name == name {
				f.apply(&opts)
				enabled = append(enabled, name)
				matched = true
				break
			}
		}
		if !matched {
			return opts, nil, fmt.Errorf("unknown intrusive family %q; valid names are: %s",
				name, strings.Join(intrusiveFamilyNames(), ", "))
		}
	}
	return opts, enabled, nil
}

// ── target / scope helpers ──────────────────────────────────────────────────

// targetBaseURL normalizes --target (+ --port) into a full http(s) URL. A
// target that already carries a scheme is used as given; otherwise https is
// assumed and the port is appended only when it is not the scheme default.
// parseScanTarget splits --target into the host and port the raw scanners
// dial and the scheme the HTTP probes use. A bare host[:port] keeps --port's
// default; a full URL uses its own scheme and port (or the scheme default,
// unless --port was given explicitly). Passing a URL used to leave it whole in
// scanHost, so every HTTP probe dialed "http://http/" instead of the target.
func parseScanTarget(raw string, port int, portSet bool) (host string, portOut int, scheme string, err error) {
	host, portOut = strings.TrimSpace(raw), port
	if host == "" {
		return "", 0, "", fmt.Errorf("empty target")
	}
	if strings.Contains(host, "://") {
		u, uerr := url.Parse(host)
		if uerr != nil {
			return "", 0, "", fmt.Errorf("unparsable URL %q: %w", host, uerr)
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", 0, "", fmt.Errorf("scheme %q is not http/https", u.Scheme)
		}
		if u.Hostname() == "" {
			return "", 0, "", fmt.Errorf("URL %q has no host", host)
		}
		host = u.Hostname()
		switch {
		case u.Port() != "":
			p, convErr := strconv.Atoi(u.Port())
			if convErr != nil {
				return "", 0, "", fmt.Errorf("invalid port %q: %w", u.Port(), convErr)
			}
			portOut = p
		case portSet:
			// an explicit --port wins over the scheme default
		case scheme == "http":
			portOut = 80
		default:
			portOut = 443
		}
		if portOut < 1 || portOut > 65535 {
			return "", 0, "", fmt.Errorf("port %d must be between 1 and 65535", portOut)
		}
		return host, portOut, scheme, nil
	}
	if h, p, serr := net.SplitHostPort(host); serr == nil {
		parsedPort, convErr := strconv.Atoi(p)
		if convErr != nil {
			return "", 0, "", fmt.Errorf("invalid --target port %q: %w", p, convErr)
		}
		if parsedPort < 1 || parsedPort > 65535 {
			return "", 0, "", fmt.Errorf("invalid --target port %d: must be between 1 and 65535", parsedPort)
		}
		return h, parsedPort, "", nil
	}
	return host, portOut, "", nil
}

func targetBaseURL(target string, port int) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("empty target")
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", fmt.Errorf("unparsable URL %q: %w", t, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("scheme %q is not http/https", u.Scheme)
		}
		if u.Host == "" {
			return "", fmt.Errorf("URL %q has no host", t)
		}
		if u.User != nil {
			return "", fmt.Errorf("URL %q must not carry userinfo", t)
		}
		return u.String(), nil
	}

	host, explicitPort := t, ""
	if h, p, err := net.SplitHostPort(t); err == nil {
		host, explicitPort = h, p
	} else if strings.Count(t, ":") > 1 {
		host = strings.Trim(t, "[]") // bare IPv6 literal without a port
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + ip.String() + "]"
	}
	if explicitPort == "" {
		if port != 443 {
			if port < 1 || port > 65535 {
				return "", fmt.Errorf("invalid --port %d", port)
			}
			explicitPort = strconv.Itoa(port)
		}
	} else if n, err := strconv.Atoi(explicitPort); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port %q", explicitPort)
	}
	if explicitPort != "" {
		return "https://" + host + ":" + explicitPort, nil
	}
	return "https://" + host, nil
}

// derivedScopePattern is the guard scope pattern for the target the operator
// explicitly named: the hostname only, with IPv6 literals bracketed. No port
// and no path prefix, so the derived scope is never wider than the named host
// and never accidentally narrower either.
func derivedScopePattern(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("target %q has no host", baseURL)
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	return host, nil
}

// parsePathList splits the comma-separated --path value into root-relative
// paths.
func parsePathList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.HasPrefix(part, "/") {
			part = "/" + part
		}
		out = append(out, part)
	}
	return out
}

// owaspBaseURLs expands the target origin by the --path entries into full probe
// base URLs. With no paths the origin itself is the single base.
func owaspBaseURLs(origin string, paths []string) []string {
	if len(paths) == 0 {
		return []string{origin}
	}
	u, err := url.Parse(origin)
	if err != nil {
		return []string{origin}
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		pu, perr := url.Parse(p)
		if perr != nil {
			continue
		}
		next := *u
		next.Path = pu.Path
		next.RawPath = pu.RawPath
		next.RawQuery = pu.RawQuery
		out = append(out, next.String())
	}
	if len(out) == 0 {
		return []string{origin}
	}
	return out
}

// gatedPhaseSkipReason explains why the gated phases (OWASP / passive /
// intrusive) are skipped. Dry-run is the only current reason: the OWASP
// checker contains probes that dial outside the safety gate, so it cannot be
// run without sending bytes. Returns "" when the phases should run.
func gatedPhaseSkipReason(dryRun bool) string {
	if dryRun {
		return "gated phases (OWASP/passive/intrusive) are skipped: the OWASP checker has probes that dial outside the safety gate, so nothing would be sent"
	}
	return ""
}
