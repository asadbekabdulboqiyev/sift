package scanner

// intrusive_probes_http.go - the HTTP-carrier probes: CRLF / response
// splitting, host-header injection and the bounded write-method probe.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ── probe 1: CRLF / response splitting ───────────────────────────────────────

// scanCRLFInjection injects a percent-encoded CRLF plus a canary header into
// parameters. It confirms only when the response actually carries the canary
// header, or an observably split Location header; a payload merely reflected
// in the body is a much weaker signal and is reported as a heuristic.
func (i *IntrusiveScanner) scanCRLFInjection(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.CRLFInjection {
		return out
	}
	for idx, p := range ep.params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		// Carrier 1: query parameter. The CRLF stays percent-encoded on the
		// wire, so it is inert until something decodes it.
		encValue := url.QueryEscape(p.value) + intrusiveCRLFSuffix
		rawURL := ep.withPairRawValue(idx, encValue)
		if snap, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, 0); ok {
			if f, hit := i.crlfFinding(rawURL, p.name, "query parameter", snap); hit {
				out = append(out, f)
			}
		}
		if !i.opts.AllowPost {
			continue
		}
		// Carrier 2: form body, only with explicit AllowPost.
		formBody := url.QueryEscape(p.name) + "=" + encValue
		if snap, ok := i.fetch(ctx, http.MethodPost, ep.asIs(), []byte(formBody), 0); ok {
			if f, hit := i.crlfFinding(ep.asIs(), p.name, "form body", snap); hit {
				out = append(out, f)
			}
		}
	}
	return out
}

// intrusiveCRLFBodyNeedles are the byte sequences that prove the injected CR/LF
// survived into the response body. Requiring the control character to be
// adjacent to the marker is deliberate: a target that strips CR and LF but
// still echoes the value leaves the bare marker behind, and reporting that as
// an injection indicator would be a false positive.
var intrusiveCRLFBodyNeedles = [][]byte{
	[]byte("\r\n" + intrusiveCRLFMarker),
	[]byte("\n" + intrusiveCRLFMarker),
}

// intrusiveCRLFReflected reports whether the response body carries the injected
// CR/LF plus canary marker, i.e. the control characters were neither rejected
// nor neutralised before output.
func intrusiveCRLFReflected(body []byte) bool {
	for _, needle := range intrusiveCRLFBodyNeedles {
		if bytes.Contains(body, needle) {
			return true
		}
	}
	return false
}

func (i *IntrusiveScanner) crlfFinding(rawURL, param, carrier string, snap intrusiveSnapshot) (Vulnerability, bool) {
	if snap.hasHeaderFold(intrusiveCRLFCanaryName) {
		return intrusiveFindingSpec{
			title:     "CRLF injection produced a response header (HTTP response splitting)",
			severity:  "high",
			category:  "A03:2021 - Injection",
			cvss:      7.5,
			cwe:       "CWE-93",
			url:       rawURL,
			parameter: param,
			evidence: intrusiveEvidence(intrusiveConfidenceConfirmed,
				fmt.Sprintf("the injected %s response header is present on a %d response, delivered via the %s carrier; the payload is inert on the wire and only becomes a header once the target decodes it",
					intrusiveCRLFCanaryName, snap.status, carrier)),
			impact:      "An attacker who can inject CRLF can split the response, forge headers (Set-Cookie, Location, Content-Type), poison caches and smuggle a second response to the client.",
			remediation: "Never write attacker-controlled bytes into response headers. Reject or percent-encode CR (0x0d) and LF (0x0a) at the boundary, and validate values against the header grammar before setting them.",
			references:  intrusiveRefCRLF,
			poc:         fmt.Sprintf("%s carrier, parameter %q, payload %q", carrier, param, intrusiveCRLFSuffix),
		}.build(i.nextVulnID), true
	}
	if snap.hasSplitLocation() {
		return intrusiveFindingSpec{
			title:     "CRLF injection split the Location header",
			severity:  "high",
			category:  "A03:2021 - Injection",
			cvss:      7.5,
			cwe:       "CWE-93",
			url:       rawURL,
			parameter: param,
			evidence: intrusiveEvidence(intrusiveConfidenceConfirmed,
				fmt.Sprintf("the response carries an observably split Location header after the %s carrier injected %q", carrier, intrusiveCRLFSuffix)),
			impact:      "A split redirect header lets an attacker control the redirect target or append headers the client will trust.",
			remediation: "Reject CR and LF in values that are copied into the Location header, and build redirects from validated, allowlisted destinations only.",
			references:  intrusiveRefCRLF,
			poc:         fmt.Sprintf("%s carrier, parameter %q, payload %q", carrier, param, intrusiveCRLFSuffix),
		}.build(i.nextVulnID), true
	}
	if intrusiveCRLFReflected(snap.body) {
		return intrusiveFindingSpec{
			title:     "CRLF payload reflected unencoded in the response body",
			severity:  "medium",
			category:  "A03:2021 - Injection",
			cvss:      5.3,
			cwe:       "CWE-93",
			url:       rawURL,
			parameter: param,
			evidence: intrusiveEvidence(intrusiveConfidenceHeuristic,
				fmt.Sprintf("the injected CR/LF sequence survives into a %d response body, immediately ahead of the canary marker %q; this is a reflection indicator, not a demonstrated header injection", snap.status, intrusiveCRLFMarker)),
			impact:      "Unencoded reflection of control characters is the precondition for response splitting and for client-side header injection in downstream components.",
			remediation: "Context-encode every reflected value and strip control characters before output.",
			references:  intrusiveRefCRLF,
			poc:         fmt.Sprintf("%s carrier, parameter %q, payload %q", carrier, param, intrusiveCRLFSuffix),
		}.build(i.nextVulnID), true
	}
	return Vulnerability{}, false
}

// ── probe 10: host header injection ─────────────────────────────────────────

// intrusiveHostReflection reports the channel (Location header or body) in
// which canary appears as a URL host, or "" when it does not. A bare echo of
// the host is deliberately not enough: only a host used to BUILD a URL is.
func intrusiveHostReflection(snap intrusiveSnapshot, canary string) string {
	if strings.Contains(snap.header.Get("Location"), canary) {
		return "Location header"
	}
	body := string(snap.body)
	for _, prefix := range []string{"http://", "https://", "//"} {
		if strings.Contains(body, prefix+canary) {
			return "response body"
		}
	}
	return ""
}

// scanHostHeader sends a forged, non-resolving Host value and reports only
// when two independent canaries are reflected into a URL. Reflection is a
// heuristic: it shows the host is trusted to build URLs, not that a specific
// flow is exploitable.
func (i *IntrusiveScanner) scanHostHeader(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.HostHeader {
		return out
	}
	if i.budget < 2 {
		return out
	}
	target := ep.asIs()
	canary := intrusiveHostCanaryPrefix + intrusiveRandToken(8) + ".invalid"
	snap, ok := i.fetch(ctx, http.MethodGet, target, nil, 0, intrusiveReqOpt{host: canary})
	if !ok {
		return out
	}
	channel := intrusiveHostReflection(snap, canary)
	if channel == "" {
		return out
	}
	if i.budget <= 0 {
		return out
	}
	canary2 := intrusiveHostCanaryPrefix + intrusiveRandToken(8) + ".invalid"
	snap2, ok := i.fetch(ctx, http.MethodGet, target, nil, 0, intrusiveReqOpt{host: canary2})
	if !ok {
		return out
	}
	channel2 := intrusiveHostReflection(snap2, canary2)
	if channel2 == "" {
		return out
	}
	severity, cvss := "medium", 5.3
	if channel == "Location header" && channel2 == "Location header" {
		severity, cvss = "high", 7.4
	}
	out = append(out, intrusiveFindingSpec{
		title:     "Host header injection indicator: forged Host reflected in a URL",
		severity:  severity,
		category:  "A03:2021 - Injection",
		cvss:      cvss,
		cwe:       "CWE-644",
		url:       target,
		parameter: "(Host header)",
		evidence: intrusiveEvidence(intrusiveConfidenceHeuristic,
			fmt.Sprintf("two independent forged Host values were reflected in the %s and then the %s; a host used to build URLs can poison password-reset links and caches, but reflection alone does not prove exploitability", channel, channel2)),
		impact:      "When the Host header builds absolute URLs, an attacker can poison password-reset links, redirects and shared caches, leading to account takeover.",
		remediation: "Do not trust the Host header: route on a configured allowlist of canonical hosts, build absolute URLs from configuration, and reject unknown hosts at the edge.",
		references:  intrusiveRefHostHeader,
		poc:         fmt.Sprintf("GET %s with Host: %s (then %s)", target, canary, canary2),
	}.build(i.nextVulnID))
	return out
}

// ── probe 11: HTTP write methods ─────────────────────────────────────────────

// scanWriteMethods is the only probe in this file that writes anything, and it
// is bounded to a random path that a GET first proves does not exist. The
// bodies are always empty: a zero-byte file at a random path, cleaned up
// afterwards, with the outcome recorded honestly in the finding.
func (i *IntrusiveScanner) scanWriteMethods(ctx context.Context) []Vulnerability {
	if !i.opts.WriteMethodProbes {
		return nil
	}
	if i.budget < intrusiveWriteRequests {
		return nil
	}
	path := "/" + intrusiveWritePathPrefix + intrusiveRandToken(intrusiveWriteRandomLen) + ".txt"
	rawURL := i.base.Scheme + "://" + i.base.Host + path

	// Precondition: prove the path does not exist. If the target answers with
	// anything but 404 we stop, because that path may be a real resource.
	pre, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
	if !ok || pre.status != http.StatusNotFound {
		return nil
	}

	// The only write: an empty-body PUT to a provably nonexistent random path.
	put, ok := i.fetch(ctx, http.MethodPut, rawURL, nil, 0)
	if !ok {
		return nil
	}
	switch put.status {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		// Accepted: verify, then clean up. 200 is included on purpose: plenty
		// of servers answer a successful PUT with an empty 200 body, and
		// treating that as "method not accepted" was a false negative.
	default:
		// 405/403/501 (and anything else) means the method is not accepted, so
		// there is nothing to clean up and nothing to report.
		return nil
	}

	created := false
	verify := "a follow-up GET could not be read"
	if after, okAfter := i.fetch(ctx, http.MethodGet, rawURL, nil, 0); okAfter {
		if after.status == http.StatusOK {
			created = true
			verify = "a follow-up GET returned 200, so the resource exists"
		} else {
			verify = fmt.Sprintf("a follow-up GET returned %d, so no resource is readable", after.status)
		}
	}

	// Cleanup: always attempted after an accepted PUT, whether or not the
	// resource became visible, and touching only the random path we wrote.
	del, delOK := i.fetch(ctx, http.MethodDelete, rawURL, nil, 0)
	var cleanup string
	switch {
	case !delOK:
		cleanup = "cleanup attempted: no (the DELETE request was refused or failed), so the zero-byte file may still exist"
	case del.status == http.StatusOK || del.status == http.StatusNoContent || del.status == http.StatusAccepted:
		cleanup = fmt.Sprintf("cleanup attempted: yes (DELETE returned %d)", del.status)
	default:
		cleanup = fmt.Sprintf("cleanup attempted: yes but it FAILED (DELETE returned %d), so the zero-byte file may still exist", del.status)
	}

	const residual = "residual side effect: a zero-byte file at a random path may have been created; "
	title := "HTTP write method accepted but no resource was created"
	severity, confidence := "medium", intrusiveConfidenceHigh
	if created {
		title = "HTTP write method accepted: a resource was created on a random path"
		severity, confidence = "high", intrusiveConfidenceConfirmed
	}
	return []Vulnerability{intrusiveFindingSpec{
		title:     title,
		severity:  severity,
		category:  "A01:2021 - Broken Access Control",
		cvss:      7.5,
		cwe:       "CWE-650",
		url:       rawURL,
		parameter: "(request method)",
		evidence: intrusiveEvidence(confidence,
			fmt.Sprintf("an empty-body PUT to a random nonexistent path returned %d; %s; %s%s",
				put.status, verify, residual, cleanup)),
		impact:      "Unrestricted write methods let an attacker create, overwrite or delete resources, and often turn a read-only flaw into remote code execution.",
		remediation: "Disable unused HTTP methods at the server or the reverse proxy, and enforce method-based authorisation on every route. Never let a client choose the method a resource accepts.",
		references:  intrusiveRefWriteMethod,
		poc: fmt.Sprintf("GET %s -> 404, PUT %s (empty body) -> %d, GET %s, DELETE %s",
			rawURL, rawURL, put.status, rawURL, rawURL),
	}.build(i.nextVulnID)}
}
