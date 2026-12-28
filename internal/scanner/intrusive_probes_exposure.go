package scanner

// intrusive_probes_exposure.go - the exposure probes: path traversal, SSRF
// indicators, XXE and the shared error-based engine (LDAP, XPath, NoSQL).

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// ── probe 4: path traversal ──────────────────────────────────────────────────

// scanPathTraversal injects read-only traversal signatures through the path and
// through every probed parameter, and confirms ONLY on unambiguous signatures.
// The response body of a traversal probe never reaches a finding: this probe
// reports "signature matched: <name>" and nothing else.
func (i *IntrusiveScanner) scanPathTraversal(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.PathTraversal {
		return out
	}
	if i.budget < (len(intrusiveTraversalPayloads)+intrusiveTraversalPathProbes)*(len(ep.params)+1) {
		// Not enough budget for the full signature sweep: run nothing rather
		// than a partial sweep that could report one signature and miss the
		// suppression canary (fail closed).
		return out
	}

	// Carrier sweep for one payload: the path, then each probed parameter.
	type carrierResponse struct {
		carrier string
		rawURL  string
		snap    intrusiveSnapshot
	}
	sweep := func(payload string) []carrierResponse {
		res := []carrierResponse{}
		pathURL := ep.withPathSegment(payload)
		if snap, ok := i.fetch(ctx, http.MethodGet, pathURL, nil, intrusiveTraversalReadLimit); ok {
			res = append(res, carrierResponse{"path", pathURL, snap})
		}
		for idx, p := range ep.params {
			if i.gateClosed || ctx.Err() != nil {
				return res
			}
			// The payload is appended raw on purpose: "..%2f" must stay
			// percent-encoded and the backslash variant must stay literal.
			rawURL := ep.withPairRawValue(idx, url.QueryEscape(p.value)+payload)
			if snap, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, intrusiveTraversalReadLimit); ok {
				res = append(res, carrierResponse{"parameter " + p.name, rawURL, snap})
			}
		}
		return res
	}

	// Step 1: the canary. A file that cannot exist must not come back with a
	// signature in it; if it does, this target echoes signatures and no
	// traversal here is proven (fail closed on that signature).
	canary := intrusiveTraversalCanaryFile + intrusiveRandToken(8) + intrusiveTraversalCanaryExt
	suppressed := map[string]bool{}
	for _, cr := range sweep(canary) {
		for _, sig := range intrusiveTraversalSignatures {
			if bytes.Contains(cr.snap.body, []byte(sig.marker)) {
				suppressed[sig.name] = true
			}
		}
	}

	// Step 2: the signatures themselves. One finding per signature per
	// endpoint, from the first carrier that matched.
	reported := map[string]bool{}
	for _, payload := range intrusiveTraversalPayloads {
		for _, cr := range sweep(payload) {
			if i.gateClosed || ctx.Err() != nil {
				return out
			}
			for _, sig := range intrusiveTraversalSignatures {
				if suppressed[sig.name] || reported[sig.name] {
					continue
				}
				if !bytes.Contains(cr.snap.body, []byte(sig.marker)) {
					continue
				}
				reported[sig.name] = true
				out = append(out, intrusiveFindingSpec{
					title:     "Path traversal signature matched: " + sig.name,
					severity:  "high",
					category:  "A01:2021 - Broken Access Control",
					cvss:      7.5,
					cwe:       "CWE-22",
					url:       cr.rawURL,
					parameter: cr.carrier,
					evidence: intrusiveEvidence(intrusiveConfidenceConfirmed,
						"signature matched: "+sig.name+" (read-only traversal probe; the response body is deliberately withheld, as is any credential-shaped content)"),
					impact:      "A traversal lets an attacker read files outside the web root, including configuration and secrets, and can escalate to full compromise.",
					remediation: "Resolve the requested path against a fixed root and reject anything that escapes it. Never build filesystem paths from raw user input, and run the service with the least filesystem privilege.",
					references:  intrusiveRefTraversal,
					poc: fmt.Sprintf("GET %s via the %s carrier with payload %q (probe file %q did not exist, which is how we know this is not an echo)",
						cr.rawURL, cr.carrier, payload, canary),
				}.build(i.nextVulnID))
			}
		}
	}
	return out
}

// ── probe 5: SSRF indicators ─────────────────────────────────────────────────

// scanSSRFIndicators injects a canary URL, a closed-port loopback URL and a
// plain canary host into URL-shaped parameters, each against a benign
// same-length control. Blind SSRF cannot be confirmed without an out-of-band
// channel, so every finding here is a heuristic and says so.
func (i *IntrusiveScanner) scanSSRFIndicators(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.SSRFIndicators {
		return out
	}
	matched := 0
	for idx, p := range ep.params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		if !intrusiveSSRFParamRe.MatchString(p.name) {
			continue
		}
		matched++
		if matched > intrusiveSSRFMaxParams {
			break
		}
		if i.budget < intrusiveSSRFRequests {
			return out
		}
		for _, payload := range intrusiveSSRFPayloads {
			// Mandatory control: a benign value of exactly the same length, so
			// a target that merely echoes a parameter of this shape produces
			// the same status and the same length, and no differential fires.
			control := intrusiveRandToken(len(payload))
			canaryURL := ep.withPairRawValue(idx, url.QueryEscape(payload))
			controlURL := ep.withPairRawValue(idx, url.QueryEscape(control))
			canarySnap, okC := i.fetch(ctx, http.MethodGet, canaryURL, nil, 0)
			controlSnap, okB := i.fetch(ctx, http.MethodGet, controlURL, nil, 0)
			if !okC || !okB {
				continue
			}
			reason := i.ssrfDifferentialReason(canarySnap, controlSnap)
			if reason == "" {
				continue
			}
			out = append(out, intrusiveFindingSpec{
				title:     "SSRF indicator in a URL-shaped parameter",
				severity:  "medium",
				category:  "A10:2021 - Server-Side Request Forgery (SSRF)",
				cvss:      5.3,
				cwe:       "CWE-918",
				url:       ep.asIs(),
				parameter: p.name,
				evidence: intrusiveEvidence(intrusiveConfidenceHeuristic,
					fmt.Sprintf("parameter %q treated the injected value %q differently from a benign same-length control (%s); blind SSRF cannot be confirmed without an out-of-band channel, and this probe uses only the RFC 2606 reserved non-resolving host %q plus loopback addresses on a closed port, so no third party was ever contacted",
						p.name, payload, reason, intrusiveSSRFCanaryHost)),
				impact:      "If the target fetches attacker-controlled URLs, an attacker can reach internal services, cloud metadata endpoints and the scanner's own network neighbourhood.",
				remediation: "Never fetch a URL taken from user input without an allowlist of schemes and destinations, and block loopback, link-local and private ranges at the resolver or the egress firewall.",
				references:  intrusiveRefSSRF,
				poc: fmt.Sprintf("GET %s with parameter %q set to %q, compared against the same parameter set to a benign same-length value",
					ep.base, p.name, payload),
			}.build(i.nextVulnID))
		}
	}
	return out
}

// ssrfDifferentialReason returns why the canary response is materially
// different from the control, or "" when it is not. Only a differential counts:
// an absolute status or length means nothing, because the control went through
// the same code path.
func (i *IntrusiveScanner) ssrfDifferentialReason(canary, control intrusiveSnapshot) string {
	if canary.status != control.status {
		return fmt.Sprintf("status %d for the canary vs %d for the control", canary.status, control.status)
	}
	if material, pct := intrusiveMaterialBodyDelta(canary, control); material {
		return fmt.Sprintf("%d%% length delta for the canary vs the control", pct)
	}
	if needle := canary.containsFold(intrusiveSSRFErrorNeedles); needle != "" && control.containsFold(intrusiveSSRFErrorNeedles) == "" {
		return fmt.Sprintf("the canary response mentions %q while the control does not", needle)
	}
	return ""
}

// ── probe 8: XML external entity (XXE) ──────────────────────────────────────

// intrusiveXXEBody builds the smallest document that declares one external
// entity and references it.
func intrusiveXXEBody(systemID string) []byte {
	return []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE r [<!ENTITY xxe SYSTEM \"" + systemID + "\">]>\n" +
		"<r>&xxe;</r>")
}

// scanXXE posts XML documents whose external entity points at a well-known
// local file, and reports only on an unambiguous signature that the
// nonexistent-file canary did not also produce. Like the traversal probe, the
// response body never reaches the finding: only the signature's name is
// reported.
func (i *IntrusiveScanner) scanXXE(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.XXE {
		return out
	}
	if i.budget < 2*len(intrusiveXXETargets) {
		// Canary + payload for every signature: no partial sweep.
		return out
	}
	target := ep.asIs()
	for _, tgt := range intrusiveXXETargets {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		canary, ok := i.fetch(ctx, http.MethodPost, target,
			intrusiveXXEBody(intrusiveXXECanaryBase+intrusiveRandToken(8)+".txt"),
			intrusiveXXEReadLimit, intrusiveReqOpt{contentType: intrusiveXXEContentType})
		if !ok {
			continue
		}
		if bytes.Contains(canary.body, []byte(tgt.sig.marker)) {
			// The signature appears even for a file that cannot exist: this
			// target echoes it, and the entity read is not proven.
			continue
		}
		snap, ok := i.fetch(ctx, http.MethodPost, target,
			intrusiveXXEBody(tgt.systemID), intrusiveXXEReadLimit, intrusiveReqOpt{contentType: intrusiveXXEContentType})
		if !ok || !bytes.Contains(snap.body, []byte(tgt.sig.marker)) {
			continue
		}
		out = append(out, intrusiveFindingSpec{
			title:     "XXE: external entity resolved a local file signature (" + tgt.sig.name + ")",
			severity:  "high",
			category:  "A05:2021 - Security Misconfiguration",
			cvss:      8.2,
			cwe:       "CWE-611",
			url:       target,
			parameter: "(request body)",
			evidence: intrusiveEvidence(intrusiveConfidenceConfirmed,
				fmt.Sprintf("the XML entity SYSTEM %q resolved to content matching the %s signature, while the same document with a nonexistent canary file did not; the response body is deliberately withheld, as is any credential-shaped content",
					tgt.systemID, tgt.sig.name)),
			impact:      "An attacker who controls XML input can read local files, reach internal services through the server, and in many parsers escalate to denial of service or code execution.",
			remediation: "Disable external entity and DTD processing in every XML parser (for example disallow-doctype-decl and secure processing), and never parse untrusted XML with a permissive default configuration.",
			references:  intrusiveRefXXE,
			poc: fmt.Sprintf("POST %s with Content-Type %s and body %q (the entity points at %s; the canary file did not exist)",
				target, intrusiveXXEContentType, string(intrusiveXXEBody(tgt.systemID)), tgt.systemID),
		}.build(i.nextVulnID))
	}
	return out
}

// ── probe 9: error-based injection families (LDAP, XPath) ───────────────────

// intrusiveErrorProbe describes an error-based injection family: payloads that
// break the surrounding grammar, needles that only appear when the server
// discloses the resulting error, and the finding metadata.
type intrusiveErrorProbe struct {
	family      string // engine name used in the evidence
	payloads    []string
	needles     []string
	maxParams   int
	controlTag  string
	title       string
	category    string
	cvss        float64
	cwe         string
	confidence  string
	references  []string
	impact      string
	remediation string
}

// scanErrorBased runs one error-based family. It reports at most one finding
// per parameter, and only when the payload - not the untouched baseline and
// not a benign same-shape control - produces the error needle.
func (i *IntrusiveScanner) scanErrorBased(ctx context.Context, ep intrusiveEndpoint, probe intrusiveErrorProbe) []Vulnerability {
	out := []Vulnerability{}
	params := ep.params
	if len(params) > probe.maxParams {
		params = params[:probe.maxParams]
	}
	if len(params) == 0 {
		return out
	}
	if i.budget < 1+len(params)*(1+len(probe.payloads)) {
		// Not enough budget for a baseline, a control and every payload:
		// run nothing rather than an uncomparable partial pass.
		return out
	}
	baseline, ok := i.fetch(ctx, http.MethodGet, ep.asIs(), nil, 0)
	if !ok {
		return out
	}
	for idx, p := range params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		controlURL := ep.withPairRawValue(idx,
			url.QueryEscape(p.value+probe.controlTag+intrusiveRandToken(6)))
		control, ok := i.fetch(ctx, http.MethodGet, controlURL, nil, 0)
		if !ok {
			continue
		}
		if control.containsFold(probe.needles) != "" {
			// The endpoint leaks this error text for benign input too, so no
			// payload can prove anything here (fail closed).
			continue
		}
		for _, payload := range probe.payloads {
			rawURL := ep.withPairRawValue(idx, url.QueryEscape(p.value+payload))
			snap, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
			if !ok {
				continue
			}
			needle := snap.containsFold(probe.needles)
			if needle == "" {
				continue
			}
			if baseline.containsFold([]string{needle}) != "" {
				continue
			}
			out = append(out, intrusiveFindingSpec{
				title:     probe.title,
				severity:  "high",
				category:  probe.category,
				cvss:      probe.cvss,
				cwe:       probe.cwe,
				url:       rawURL,
				parameter: p.name,
				evidence: intrusiveEvidence(probe.confidence,
					fmt.Sprintf("payload %q produced %s error text (%q) that neither the untouched baseline nor the benign same-shape control produced; an error is a signal, not proof of a query", payload, probe.family, needle)),
				impact:      probe.impact,
				remediation: probe.remediation,
				references:  probe.references,
				poc:         fmt.Sprintf("GET %s with parameter %q set to <original value> + %q", rawURL, p.name, payload),
			}.build(i.nextVulnID))
			break // one finding per parameter is enough
		}
	}
	return out
}

// scanLDAPInjection probes for LDAP filter errors (heuristic).
func (i *IntrusiveScanner) scanLDAPInjection(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	if !i.opts.LDAPInjection {
		return []Vulnerability{}
	}
	return i.scanErrorBased(ctx, ep, intrusiveLDAPProbe)
}

// scanXPathInjection probes for XPath expression errors (heuristic).
func (i *IntrusiveScanner) scanXPathInjection(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	if !i.opts.XPathInjection {
		return []Vulnerability{}
	}
	return i.scanErrorBased(ctx, ep, intrusiveXPathProbe)
}

// scanNoSQLInjection probes for NoSQL driver errors (heuristic).
func (i *IntrusiveScanner) scanNoSQLInjection(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	if !i.opts.NoSQLInjection {
		return []Vulnerability{}
	}
	return i.scanErrorBased(ctx, ep, intrusiveNoSQLProbe)
}
