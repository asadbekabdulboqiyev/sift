package scanner

// HTTP/3 (QUIC) capability probe.
//
// internal/http3 already implements the probe (Alt-Svc detection plus a real
// QUIC handshake), but no scan path called it: it was dead code behind a
// "planned feature" comment. This check closes that gap under exactly the same
// authorization rules as every other probe:
//
//   - it is opt-in (PassiveOptions.HTTP3), because a QUIC handshake costs up to
//     six seconds and originates UDP traffic a plain passive scan never sends;
//   - the target must be HTTPS, since HTTP/3 is TLS-only;
//   - the requester must be a *Guard with a socket-level DialControl, which the
//     probe installs on the Alt-Svc TCP dial and on every resolved UDP answer;
//   - the exact URL the probe fetches (the target root, `GET /`) passes
//     Guard.Check, so a path-scoped allowlist such as `example.com /api` also
//     scopes this probe;
//   - the probe draws from the Guard's rate limiter, request budget and
//     request accounting (reserveRawProbe), and its Alt-Svc GET carries the
//     scanner User-Agent like every other Guard request;
//   - when an egress proxy is configured the probe is skipped with a note:
//     raw TCP/QUIC dials cannot honour HTTP proxying, and silently bypassing
//     the configured egress path would defeat deployments that rely on it.
//
// The probe reports a capability, not an exploit: a reachable H3 endpoint is an
// informational note (no action), while Alt-Svc advertising h3 that no QUIC
// handshake answers is a low-severity inconsistency worth fixing. A dial
// *refused by our own gate* is neither: it is recorded as a probe note.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/http3"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// http3Port returns the port the probe dials: the target's own port, or 443.
func http3Port(p *PassiveScanner) int {
	if raw := p.base.Port(); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return 443
}

// http3Finding maps a probe result to a finding. It is pure so the mapping can
// be tested without dialing anything: only an actual QUIC handshake or a
// mismatched Alt-Svc advertisement is worth reporting.
func http3Finding(res *http3.ProbeResult) (name, title, severity string, ok bool) {
	if res == nil {
		return "", "", "", false
	}
	switch {
	case res.H3Reachable:
		return "http3-reachable", "HTTP/3 (QUIC) is supported", "info", true
	case res.AltSvcH3:
		return "http3-altsvc-mismatch", "Alt-Svc advertises HTTP/3 but QUIC is unreachable", "low", true
	}
	return "", "", "", false
}

// http3Refusal reports whether a probe error string is our own gate refusing
// the dial (scope/authorization), as opposed to a genuine transport failure.
// A refusal must never be reported as a target misconfiguration.
func http3Refusal(errText string) bool {
	s := strings.ToLower(errText)
	return strings.Contains(s, "refusing") || strings.Contains(s, "authz") || strings.Contains(s, "not authorized")
}

// checkHTTP3 runs the HTTP/3 probe when it is enabled and authorized.
func (p *PassiveScanner) checkHTTP3(ctx context.Context, acc *passiveFindingSet, _ []*passiveResponse, _ *passiveSoft404Baseline) {
	if p == nil || !p.opts.HTTP3 || p.base == nil || p.base.Scheme != "https" {
		return
	}
	// The probe fetches the target root (its Alt-Svc GET is `GET /`), so the
	// root URL — not the configured base path — is what must be authorized.
	root := *p.base
	root.Path = "/"
	root.RawQuery = ""
	root.Fragment = ""
	rootStr := root.String()

	g, ok := p.req.(*Guard)
	if !ok || g == nil {
		p.passiveNote(rootStr, http.MethodGet, errors.New("http3: requester is not a Guard; probe skipped"))
		return
	}
	control := g.DialControl()
	if control == nil {
		p.passiveNote(rootStr, http.MethodGet, errors.New("http3: the requester has no dial-time authorization hook; probe skipped"))
		return
	}
	if g.cfg.Proxy != nil {
		if proxyURL, perr := g.cfg.Proxy(&http.Request{URL: &root}); perr == nil && proxyURL != nil {
			p.passiveNote(rootStr, http.MethodGet, errors.New("http3: an egress proxy is configured and raw QUIC cannot honour it; probe skipped"))
			return
		}
	}
	if err := g.Check(ctx, http.MethodGet, rootStr, false); err != nil {
		p.passiveNote(rootStr, http.MethodGet, fmt.Errorf("http3: policy refused the probe: %w", err))
		return
	}
	if g.cfg.DryRun {
		return
	}
	if err := g.reserveRawProbe(ctx, rootStr); err != nil {
		p.passiveNote(rootStr, http.MethodGet, fmt.Errorf("http3: %w", err))
		return
	}

	host := p.base.Hostname()
	// The advertised Alt-Svc port is target-controlled input: before the
	// probe retargets its QUIC dial there, that exact URL must pass the
	// same Guard.Check (and draw budget) as the root probe, so a
	// port-scoped allowlist actually scopes the UDP leg too.
	portValidator := func(vctx context.Context, h string, port int) error {
		altURL := (&url.URL{Scheme: "https", Host: net.JoinHostPort(h, strconv.Itoa(port)), Path: "/"}).String()
		if err := g.Check(vctx, http.MethodGet, altURL, false); err != nil {
			return err
		}
		return g.reserveRawProbe(vctx, altURL)
	}
	res, err := http3.ProbeWithGateContextValidated(ctx, host, http3Port(p), control, g.cfg.InsecureSkipVerify, core.ScannerUserAgent, portValidator)
	if err != nil {
		p.passiveNote(rootStr, http.MethodGet, fmt.Errorf("http3: %w", err))
		return
	}
	if !res.H3Reachable && http3Refusal(res.Error) {
		p.passiveNote(rootStr, http.MethodGet, fmt.Errorf("http3: gate refused the QUIC dial: %s", res.Error))
		return
	}
	name, title, sev, ok := http3Finding(res)
	if !ok {
		if res.Error != "" {
			p.passiveNote(rootStr, http.MethodGet, fmt.Errorf("http3: probe produced no finding: %s", res.Error))
		}
		return
	}

	confidence := passiveConfidenceInformational
	impact := "None by itself: HTTP/3 is an additional transport, and supporting it is a capability, not a weakness."
	remediation := "No action required. If QUIC matters to you, include it in load tests and firewall rules."
	if sev != "info" {
		confidence = passiveConfidenceHeuristic
		impact = "Clients that follow Alt-Svc will try QUIC, fail the handshake and fall back to TCP, adding a wasted round trip; or a middlebox is silently dropping UDP/443."
		remediation = "Either serve HTTP/3 on the advertised port (UDP open end to end) or remove the h3 Alt-Svc advertisement."
	}
	acc.add("http3", name, Vulnerability{
		Title:     title,
		Severity:  sev,
		Category:  passiveCategoryMisconfig,
		CWE:       "CWE-16",
		URL:       rootStr,
		Parameter: "Alt-Svc",
		Evidence: passiveEvidence(confidence,
			fmt.Sprintf("%s:%d Alt-Svc advertises h3: %t (advertised port %d); QUIC handshake succeeded: %t; negotiated ALPN: %q; handshake latency: %s; probe error: %q.",
				res.Host, res.Port, res.AltSvcH3, res.AltSvcPort, res.H3Reachable, res.Negotiated, res.H3Latency.Round(1000000), res.Error),
			"the advertisement and the handshake are measured separately, so a target that only claims h3 is not mistaken for one that speaks it; the QUIC dial ran through the Guard's socket-level authorization hook."),
		Impact:      impact,
		Remediation: remediation,
	})
}
