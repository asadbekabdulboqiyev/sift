package scanner

// intrusive_probes_injection.go - the injection probes that prove
// evaluation: boolean and time-based SQLi, template injection and shell
// arithmetic command injection.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ── probe 2: boolean-based SQL injection ─────────────────────────────────────

// scanBooleanSQLi compares a "true" payload against a "false" payload and
// reports only when those two differ materially while a benign
// differing-suffix control does not. Without that control this probe is just a
// cache/echo/normalization noise detector, which is why it is mandatory.
func (i *IntrusiveScanner) scanBooleanSQLi(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.BooleanSQLi {
		return out
	}
	if i.budget < len(ep.params)*intrusiveSQLiRequests {
		// Not enough budget for a complete comparison on every parameter: run
		// no half comparisons at all (fail closed).
		return out
	}
	for idx, p := range ep.params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		rawURL := func(payload string) string {
			return ep.withPairRawValue(idx, url.QueryEscape(p.value+payload))
		}
		quoteTrue, okQ1 := i.fetch(ctx, http.MethodGet, rawURL(intrusiveSQLiQuoteTrue), nil, 0)
		quoteFalse, okQ2 := i.fetch(ctx, http.MethodGet, rawURL(intrusiveSQLiQuoteFalse), nil, 0)
		numTrue, okN1 := i.fetch(ctx, http.MethodGet, rawURL(intrusiveSQLiNumTrue), nil, 0)
		numFalse, okN2 := i.fetch(ctx, http.MethodGet, rawURL(intrusiveSQLiNumFalse), nil, 0)
		if !okQ1 || !okQ2 || !okN1 || !okN2 {
			continue
		}
		// The mandatory benign control: two same-shape values whose only
		// difference is a random suffix. If those differ materially, so does
		// everything on this endpoint, and nothing here proves anything.
		ctrlA, okC1 := i.fetch(ctx, http.MethodGet,
			rawURL(intrusiveSQLiControlTag+intrusiveRandToken(6)), nil, 0)
		ctrlB, okC2 := i.fetch(ctx, http.MethodGet,
			rawURL(intrusiveSQLiControlTag+intrusiveRandToken(6)), nil, 0)
		if !okC1 || !okC2 {
			continue
		}
		controlDiffers, controlPct := intrusiveMaterialBodyDelta(ctrlA, ctrlB)
		if controlDiffers {
			// Fail closed: the endpoint is non-deterministic, so no pair of
			// responses proves anything at all.
			continue
		}
		quoteDiffers, quotePct := intrusiveMaterialBodyDelta(quoteTrue, quoteFalse)
		numDiffers, numPct := intrusiveMaterialBodyDelta(numTrue, numFalse)
		if !quoteDiffers && !numDiffers {
			continue
		}
		pairs := []string{}
		if quoteDiffers {
			pairs = append(pairs, fmt.Sprintf("%q vs %q (%d%% length delta)", intrusiveSQLiQuoteTrue, intrusiveSQLiQuoteFalse, quotePct))
		}
		if numDiffers {
			pairs = append(pairs, fmt.Sprintf("%q vs %q (%d%% length delta)", intrusiveSQLiNumTrue, intrusiveSQLiNumFalse, numPct))
		}
		out = append(out, intrusiveFindingSpec{
			title:     "Boolean-based SQL injection indicator",
			severity:  "high",
			category:  "A03:2021 - Injection",
			cvss:      8.2,
			cwe:       "CWE-89",
			url:       ep.asIs(),
			parameter: p.name,
			evidence: intrusiveEvidence(intrusiveConfidenceHeuristic,
				fmt.Sprintf("payload pair(s) %s produced materially different responses, while the mandatory benign differing-suffix control did not differ (%d%% length delta, hash %s vs %s); this is a differential signal only, no query was executed or verified",
					strings.Join(pairs, "; "), controlPct, ctrlA.hash[:12], ctrlB.hash[:12])),
			impact:      "If the differential is caused by a query, an attacker can read or infer arbitrary database data without any write access, and in many deployments escalate to code execution.",
			remediation: "Use parameterised queries or a safe ORM for every database interaction, and never concatenate user input into SQL. Keep the database account least-privileged.",
			references:  intrusiveRefSQLi,
			poc: fmt.Sprintf("GET %s with parameter %q set to <original value> + %s, compared against the same with %s",
				ep.base, p.name, intrusiveSQLiQuoteTrue, intrusiveSQLiQuoteFalse),
		}.build(i.nextVulnID))
	}
	return out
}

// ── probe 3: time-based SQL injection ────────────────────────────────────────

// scanTimeBasedSQLi measures a payload-free baseline, then asks for a
// hard-capped 2s database sleep. Timing is always a heuristic: a slow response
// proves delay, never a specific engine.
func (i *IntrusiveScanner) scanTimeBasedSQLi(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.TimeBasedSQLi {
		return out
	}
	params := ep.params
	if len(params) > intrusiveTimeMaxParams {
		params = params[:intrusiveTimeMaxParams]
	}
	for idx, p := range params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		// Precondition: a baseline we can trust.
		baseline, ok := i.timeBaseline(ctx, ep, idx, p)
		if !ok {
			continue
		}
		threshold := 3 * baseline
		if threshold < i.timeFloor {
			threshold = i.timeFloor
		}
		for _, payload := range []string{intrusiveSleepMySQL, intrusiveSleepPostgres} {
			if i.timeBudget < intrusiveTimeRepeats {
				// Not enough budget for a full sample set: report nothing.
				return out
			}
			over, worst := 0, time.Duration(0)
			for r := 0; r < intrusiveTimeRepeats; r++ {
				rawURL := ep.withPairRawValue(idx, url.QueryEscape(p.value+payload))
				start := time.Now()
				_, sent := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
				elapsed := time.Since(start)
				if !sent {
					break
				}
				// The per-family cap is a real budget, not a comment: spend it.
				i.timeBudget--
				if elapsed > worst {
					worst = elapsed
				}
				if elapsed > threshold {
					over++
				}
			}
			if over < intrusiveTimeConfirms {
				continue
			}
			out = append(out, intrusiveFindingSpec{
				title:     "Time-based SQL injection indicator",
				severity:  "high",
				category:  "A03:2021 - Injection",
				cvss:      8.2,
				cwe:       "CWE-89",
				url:       ep.asIs(),
				parameter: p.name,
				evidence: intrusiveEvidence(intrusiveConfidenceHeuristic,
					fmt.Sprintf("payload %q delayed the response for %s on %d of %d repeats, against a %s threshold derived from a %s baseline (baseline requests are payload-free); the sent sleep is hard-capped at 2s and timing alone can never prove a specific engine",
						payload, worst.Round(time.Millisecond), over, intrusiveTimeRepeats, threshold.Round(time.Millisecond), baseline.Round(time.Millisecond))),
				impact:      "A blind, time-based injection lets an attacker exfiltrate database contents one bit at a time without any visible error or write.",
				remediation: "Use parameterised queries for every database interaction, and treat any endpoint whose response time tracks user input as a defect until proven otherwise.",
				references:  intrusiveRefBlindSQLi,
				poc: fmt.Sprintf("GET %s with parameter %q set to <original value> + %q, repeated %d times",
					ep.base, p.name, payload, intrusiveTimeRepeats),
			}.build(i.nextVulnID))
		}
	}
	return out
}

// timeBaseline takes payload-free samples and returns their median. It fails
// closed when the endpoint is too noisy for a delay to mean anything.
func (i *IntrusiveScanner) timeBaseline(ctx context.Context, ep intrusiveEndpoint, idx int, p intrusiveParam) (time.Duration, bool) {
	zero := time.Duration(0)
	if i.timeBudget < intrusiveTimeBaselineN+intrusiveTimeRepeats {
		return zero, false
	}
	rawURL := ep.withPairRawValue(idx, url.QueryEscape(p.value))
	samples := make([]time.Duration, 0, intrusiveTimeBaselineN)
	for r := 0; r < intrusiveTimeBaselineN; r++ {
		start := time.Now()
		_, sent := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
		if !sent {
			return zero, false
		}
		i.timeBudget--
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(a, b int) bool { return samples[a] < samples[b] })
	median := samples[len(samples)/2]
	slowest := samples[len(samples)-1]
	ceiling := intrusiveTimeJitterFactor * maxDuration(median, intrusiveTimeNoiseFloor)
	if slowest > ceiling {
		// Fail closed: the baseline is unstable, so no delay we measure later
		// can be attributed to a payload.
		return zero, false
	}
	return median, true
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

// ── probe 6: server-side template injection ─────────────────────────────────

// scanSSTI injects arithmetic expressions in several template syntaxes and
// reports only when the target EVALUATES them. Three independent conditions
// must hold, so none of the common false positives survives:
//
//   - the response contains the random product as a standalone number (a page
//     that merely echoes the payload contains the operands, never the product);
//   - the untouched baseline response does not contain it (a static page number
//     cannot be mistaken for evaluation);
//   - a second, independently randomized pair in the same syntax is evaluated
//     too (an accidental digit collision cannot happen twice).
//
// The expression is wrapped in non-digit delimiters so a product emitted next
// to the original value is still seen as a standalone number.
func (i *IntrusiveScanner) scanSSTI(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.SSTI || len(ep.params) == 0 {
		return out
	}
	if i.budget < 1+len(intrusiveSSTIFamilies)*len(ep.params) {
		// Not enough budget for a complete pass over every parameter: run
		// nothing rather than a partial pass that could report one hit and miss
		// the confirmation of another (fail closed).
		return out
	}
	baseline, ok := i.fetch(ctx, http.MethodGet, ep.asIs(), nil, 0)
	if !ok {
		return out
	}

	// draw returns a fresh operand pair and its product that the untouched
	// baseline does not already contain.
	draw := func() (string, string, bool) { return intrusiveDrawProduct(baseline.body) }

	for idx, p := range ep.params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		for _, family := range intrusiveSSTIFamilies {
			expr, product, ok := draw()
			if !ok {
				continue
			}
			rawURL := ep.withPairRawValue(idx, url.QueryEscape(
				p.value+intrusiveSSTIDelimiter+family.prefix+expr+family.suffix+intrusiveSSTIDelimiter))
			snap, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
			if !ok || !intrusiveBodyHasNumber(snap.body, product) {
				continue
			}
			// Confirm with an independent pair before claiming evaluation.
			if i.budget <= 0 {
				continue
			}
			expr2, product2, ok := draw()
			if !ok || product2 == product {
				continue
			}
			rawURL2 := ep.withPairRawValue(idx, url.QueryEscape(
				p.value+intrusiveSSTIDelimiter+family.prefix+expr2+family.suffix+intrusiveSSTIDelimiter))
			snap2, ok := i.fetch(ctx, http.MethodGet, rawURL2, nil, 0)
			if !ok || !intrusiveBodyHasNumber(snap2.body, product2) {
				continue
			}
			out = append(out, intrusiveFindingSpec{
				title:     "Server-side template injection: arithmetic expression evaluated (" + family.name + ")",
				severity:  "high",
				category:  "A03:2021 - Injection",
				cvss:      8.1,
				cwe:       "CWE-1336",
				url:       rawURL,
				parameter: p.name,
				evidence: intrusiveEvidence(intrusiveConfidenceHigh,
					fmt.Sprintf("%s expression %q evaluated to %s, and the independent pair %q evaluated to %s; the untouched baseline contained neither product",
						family.name, family.prefix+expr+family.suffix, product, family.prefix+expr2+family.suffix, product2)),
				impact:      "Template injection lets an attacker run template code on the server, which commonly escalates to remote code execution, arbitrary file read and secret disclosure.",
				remediation: "Never build a template from user input. Use fixed templates and pass user data as context values, and run the template engine with the least privilege.",
				references:  intrusiveRefSSTI,
				poc:         fmt.Sprintf("GET %s with the %s family: %q evaluated to %s", rawURL, family.name, family.prefix+expr+family.suffix, product),
			}.build(i.nextVulnID))
		}
	}
	return out
}

// ── probe 7: command injection ──────────────────────────────────────────────

// scanCommandInjection injects shell arithmetic (`echo $((a*b))`) in several
// shell syntaxes and reports only when a shell computes the random product.
// The injected command only computes and prints a number: nothing is read,
// written or contacted. Three conditions must hold, mirroring the SSTI probe:
//
//   - the product appears as a standalone number and the untouched baseline
//     does not contain it;
//   - a second independently randomized pair is also computed;
//   - the same operands in the family's non-shell control ("echo ((a*b))",
//     which a shell prints literally) are NOT computed: an application that
//     merely multiplies numbers is not command injection.
func (i *IntrusiveScanner) scanCommandInjection(ctx context.Context, ep intrusiveEndpoint) []Vulnerability {
	out := []Vulnerability{}
	if !i.opts.CommandInjection {
		return out
	}
	params := ep.params
	if len(params) > intrusiveCmdMaxParams {
		params = params[:intrusiveCmdMaxParams]
	}
	if len(params) == 0 {
		return out
	}
	if i.budget < 1+len(intrusiveCmdFamilies)*len(params) {
		// Not enough budget for a complete pass: run nothing rather than a
		// partial pass that could report an unconfirmed hit (fail closed).
		return out
	}
	baseline, ok := i.fetch(ctx, http.MethodGet, ep.asIs(), nil, 0)
	if !ok {
		return out
	}
	draw := func() (string, string, bool) { return intrusiveDrawProduct(baseline.body) }
	for idx, p := range params {
		if i.gateClosed || ctx.Err() != nil {
			return out
		}
		for _, family := range intrusiveCmdFamilies {
			expr, product, ok := draw()
			if !ok {
				continue
			}
			rawURL := ep.withPairRawValue(idx, url.QueryEscape(p.value+fmt.Sprintf(family.payload, expr)))
			snap, ok := i.fetch(ctx, http.MethodGet, rawURL, nil, 0)
			if !ok || !intrusiveBodyHasNumber(snap.body, product) {
				continue
			}
			if i.budget <= 0 {
				continue
			}
			expr2, product2, ok := draw()
			if !ok || product2 == product {
				continue
			}
			rawURL2 := ep.withPairRawValue(idx, url.QueryEscape(p.value+fmt.Sprintf(family.payload, expr2)))
			snap2, ok := i.fetch(ctx, http.MethodGet, rawURL2, nil, 0)
			if !ok || !intrusiveBodyHasNumber(snap2.body, product2) {
				continue
			}
			// The non-shell control: a shell prints it literally, so a
			// computed control means an application-side evaluator instead.
			if i.budget <= 0 {
				continue
			}
			expr3, product3, ok := draw()
			if !ok || product3 == product || product3 == product2 {
				continue
			}
			control := fmt.Sprintf(family.control, expr3)
			ctrlURL := ep.withPairRawValue(idx, url.QueryEscape(p.value+control))
			ctrl, ok := i.fetch(ctx, http.MethodGet, ctrlURL, nil, 0)
			if !ok || intrusiveBodyHasNumber(ctrl.body, product3) {
				continue
			}
			out = append(out, intrusiveFindingSpec{
				title:     "Command injection indicator: shell arithmetic was computed",
				severity:  "critical",
				category:  "A03:2021 - Injection",
				cvss:      9.8,
				cwe:       "CWE-78",
				url:       rawURL,
				parameter: p.name,
				evidence: intrusiveEvidence(intrusiveConfidenceHigh,
					fmt.Sprintf("the %q family computed %s and the independent pair %s; the non-shell control %q stayed literal, so this is shell evaluation and not an application-side calculator (the injected command only printed a number)",
						family.name, product, product2, control)),
				impact:      "Command injection lets an attacker run arbitrary operating-system commands as the web user, which is usually full server compromise: secrets, files and pivot access.",
				remediation: "Never pass user input to a shell. Use an API that takes an argument vector, allowlist the exact accepted values, and drop shell metacharacters at the boundary.",
				references:  intrusiveRefCmdInj,
				poc:         fmt.Sprintf("GET %s with parameter %q set to <original value> + %q; the product %s appeared only for the shell form", rawURL, p.name, fmt.Sprintf(family.payload, expr), product),
			}.build(i.nextVulnID))
		}
	}
	return out
}
