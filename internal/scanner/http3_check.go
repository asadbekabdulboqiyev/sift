package scanner

// HTTP/3 (QUIC) capability probe.
//
// internal/http3 already implements the probe (Alt-Svc detection plus a real
// QUIC handshake), but no scan path called it: it was dead code behind a
// "planned feature" comment. This check closes that gap under exactly the same
// authorization rules as every other probe:
//
//   - it is opt-in (PassiveOptions.HTTP3), because a QUIC handshake costs up to
//     six seconds;
//   - the target must be HTTPS, since HTTP/3 is TLS-only;
//   - the requester must be a *Guard with a socket-level DialControl, which the
//     probe installs on the Alt-Svc TCP dial and on every resolved UDP answer;
//   - the URL passes Guard.Check first, and the probe reserves one request from
//     the Guard budget.
//
// The probe reports a capability, not an exploit: a reachable H3 endpoint is an
// informational note (no action), while Alt-Svc advertising h3 that no QUIC
// handshake answers is a low-severity inconsistency worth fixing.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/asadbekabdulboqiyev/sift/internal/http3"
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

// checkHTTP3 runs the HTTP/3 probe when it is enabled and authorized.
func (p *PassiveScanner) checkHTTP3(ctx context.Context, acc *passiveFindingSet, _ []*passiveResponse, _ *passiveSoft404Baseline) {
	if p == nil || !p.opts.HTTP3 || p.base == nil || p.base.Scheme != "https" {
		return
	}
	g, ok := p.req.(*Guard)
	if !ok || g == nil {
		return
	}
	control := g.DialControl()
	if control == nil {
		p.passiveNote(p.base.String(), http.MethodGet, errors.New("http3: the requester has no dial-time authorization hook; probe skipped"))
		return
	}
	if g.cfg.DryRun {
		return
	}
	if err := g.Check(ctx, http.MethodGet, p.base.String(), false); err != nil {
		p.passiveNote(p.base.String(), http.MethodGet, fmt.Errorf("http3: policy refused the probe: %w", err))
		return
	}
	if !g.reserveBudget() {
		p.passiveNote(p.base.String(), http.MethodGet, errors.New("http3: request budget exhausted; probe skipped"))
		return
	}

	host := p.base.Hostname()
	res, err := http3.ProbeWithGate(host, http3Port(p), control, g.cfg.InsecureSkipVerify)
	if err != nil {
		p.passiveNote(p.base.String(), http.MethodGet, fmt.Errorf("http3: %w", err))
		return
	}
	name, title, sev, ok := http3Finding(res)
	if !ok {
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
		URL:       p.base.String(),
		Parameter: "Alt-Svc",
		Evidence: passiveEvidence(confidence,
			fmt.Sprintf("%s:%d Alt-Svc advertises h3: %t; QUIC handshake succeeded: %t; negotiated ALPN: %q; handshake latency: %s; probe error: %q.",
				res.Host, res.Port, res.AltSvcH3, res.H3Reachable, res.Negotiated, res.H3Latency.Round(1000000), res.Error),
			"the advertisement and the handshake are measured separately, so a target that only claims h3 is not mistaken for one that speaks it; the QUIC dial ran through the Guard's socket-level authorization hook."),
		Impact:      impact,
		Remediation: remediation,
	})
}
