// intrusive.go is the deliberately dangerous half of the OWASP web-vulnerability
// scanner: the probes that inject payloads into a live target. Everything here
// is OFF BY DEFAULT and non-destructive by construction.
//
// SAFETY RULES (these are the point of the file, not a preamble)
//
//  1. Canary origins only. Every value a probe injects that is meant to "come
//     back" uses the reserved, non-resolving TLD ss-canary.invalid (RFC 2606).
//     The scanner is structurally incapable of causing a request to a third
//     party: it never uses 169.254.169.254 or any cloud metadata address, and
//     never phones a public collaborator (interactsh-style) service. That
//     trades away the detection of a few blind SSRF cases for the guarantee
//     that the tool can never pull cloud credentials or leak scan traffic to
//     an outside box.
//  2. No writes, ever, except the bounded write-method probe. Probe bodies are
//     empty. No DDL, no DML, no stacked queries, no file uploads, no brute
//     force, no DoS amplification: no large bodies and no concurrency at all
//     (ScanAll is strictly sequential).
//  3. Never print sensitive file contents. Path traversal reports ONLY
//     "signature matched: <name>"; the response body of a traversal probe can
//     never reach Evidence or PoC, and neither can anything credential-shaped.
//  4. Bounded work. MaxParams/MaxEndpoints caps, hard-coded per-probe request
//     caps (documented as consts below), a hard cap on the SENT sleep
//     duration, the core.Requester's timeout/budget/rate policy, and core.ReadBody caps
//     on every response (4 KiB for traversal).
//  5. Read-only verbs by default. GET only unless AllowPost is set explicitly;
//     the only PUT/DELETE in this file is the write-method probe.
//  6. Fail closed. A precondition that cannot be proven (an absent write
//     method, an unstable timing baseline, a target that echoes signatures for
//     every path) means the probe does not run and no finding is emitted,
//     never a guess.
//
// A probe runs only when BOTH its IntrusiveOptions flag is set AND the
// core.Requester's intrusive opt-in allows it (Check(ctx, method, url, true)).
// With every flag false, ScanAll returns nothing, Enabled() returns nothing,
// and not a single byte is sent.
//
// DELIBERATE OMISSIONS
//
//   - Header-carrier CRLF injection is NOT implemented. Go's net/http
//     transport refuses to write a header value containing CR/LF ("net/http:
//     invalid header field value"), so a request whose request headers carry a
//     raw CRLF cannot be expressed in this codebase at all. Only the
//     query-parameter carrier and the form-body carrier exist, and both cover
//     the same server-side defect (a value that is decoded and echoed into a
//     response header).
//   - Blind SSRF without an out-of-band channel cannot be confirmed. SSRF
//     findings are labelled heuristic and the evidence says exactly that.
//
// A single IntrusiveScanner is single-use: ScanAll is not re-entrant, shares
// its request budget across calls, and must not be run concurrently.
package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// ── public API ───────────────────────────────────────────────────────────────

// IntrusiveOptions selects which intrusive probe families may run. Every family
// is off by default: the zero value sends nothing and finds nothing.
type IntrusiveOptions struct {
	// CRLFInjection probes header/response-splitting indicators by injecting a
	// percent-encoded CRLF plus a canary header into parameters.
	CRLFInjection bool

	// BooleanSQLi compares "' AND 1=1-- " against "' AND 1=2-- " (and
	// "1 AND 1=1" against "1 AND 1=2") on the same parameter, and refuses to
	// report unless a benign differing-suffix control stays identical.
	BooleanSQLi bool

	// TimeBasedSQLi measures a baseline and then asks for a hard-capped 2s
	// database sleep. It is the only probe with a timing side effect on the
	// target, and it is the slowest probe by construction.
	TimeBasedSQLi bool

	// PathTraversal injects read-only traversal signatures (plus a nonexistent
	// canary file) and confirms ONLY on unambiguous signatures.
	PathTraversal bool

	// SSRFIndicators injects canary and closed-port loopback URLs into
	// URL-shaped parameters and looks for a differential signal.
	SSRFIndicators bool

	// SSTI injects arithmetic expressions in several template syntaxes and
	// reports only when the target EVALUATES them: the response must contain
	// the random product as a standalone number, the untouched baseline must
	// not, and a second independently randomized pair must also be evaluated.
	SSTI bool

	// CommandInjection injects shell-arithmetic payloads ("; echo $((a*b)) ;"
	// and friends) and reports only when a shell computes the random product;
	// the same operands in a non-shell control must stay literal. The injected
	// command only computes and prints a number: nothing is read, written or
	// contacted.
	CommandInjection bool

	// XXE posts XML bodies carrying an external entity for a known local file
	// signature, with a nonexistent-file canary as the suppression control.
	// It sends POST requests with an XML body independently of AllowPost.
	XXE bool

	// LDAPInjection injects filter-breaking payloads and reports only when the
	// target discloses an LDAP error that neither the untouched baseline nor a
	// benign same-shape control produces.
	LDAPInjection bool

	// XPathInjection injects expression-breaking payloads and reports only
	// when the target discloses an XPath error that neither the untouched
	// baseline nor a benign same-shape control produces.
	XPathInjection bool

	// NoSQLInjection injects query-operator and string-breaking payloads and
	// reports only when the target discloses a NoSQL driver error that neither
	// the untouched baseline nor a benign same-shape control produces.
	NoSQLInjection bool

	// HostHeader sends requests with a forged, non-resolving Host header and
	// reports only when two independent canary hosts are reflected into a URL
	// (Location header or an absolute URL in the body).
	HostHeader bool

	// WriteMethodProbes issues PUT and DELETE against a random, provably
	// nonexistent path. It is the only probe that writes anything.
	WriteMethodProbes bool

	// AllowPost allows POST bodies as a probe carrier. When it is false only
	// GET is used (the write-method probe's PUT/DELETE is a separate,
	// independently gated family).
	AllowPost bool

	// MaxParams caps how many parameters are probed per endpoint. <=0 means 3.
	MaxParams int

	// MaxEndpoints caps how many endpoints are probed. <=0 means 5.
	MaxEndpoints int
}

// IntrusiveScanner runs the intrusive probes. Build it with
// NewIntrusiveScanner, which fails closed on anything questionable.
type IntrusiveScanner struct {
	base *url.URL
	req  core.Requester
	opts IntrusiveOptions

	// ids is owned by this scanner instance so parallel runs keep independent
	// finding sequences.
	ids vulnIDGenerator

	// budget and timeBudget bound the total requests this scanner will ever
	// attempt, independently of the core.Requester's own budget.
	budget     int
	timeBudget int

	// timeFloor is the detection floor for the time-based probe. It defaults
	// to intrusiveTimeFloor (2s). Tests may lower it; nothing ever lowers the
	// SLEEP(2)/pg_sleep(2) that is actually SENT to the target.
	timeFloor time.Duration

	// gateClosed records a structural refusal from the core.Requester
	// (core.ErrIntrusiveDisabled or core.ErrOutOfScope), so the scan stops asking instead
	// of burning the whole budget on refusals.
	gateClosed bool
}

// NewIntrusiveScanner builds an intrusive scanner for baseURL.
//
// It fails closed: a nil core.Requester, an empty or unparsable URL, a URL without a
// host, a URL carrying userinfo, or a scheme other than http/https are all
// construction errors. Nothing is sent here — the constructor touches no
// network at all.
func NewIntrusiveScanner(baseURL string, req core.Requester, opts IntrusiveOptions) (*IntrusiveScanner, error) {
	if req == nil {
		return nil, errors.New("intrusive scanner: nil core.Requester (fail closed)")
	}
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return nil, errors.New("intrusive scanner: empty base URL (fail closed)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("intrusive scanner: unparsable base URL: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("intrusive scanner: base URL has no host (fail closed)")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("intrusive scanner: scheme %q is not http(s) (fail closed)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("intrusive scanner: base URL carries userinfo (fail closed)")
	}
	// A fragment is never sent and only confuses request URL reconstruction.
	u.Fragment, u.RawFragment = "", ""
	u.Scheme = scheme

	opts.MaxParams = intrusiveClampCap(opts.MaxParams, intrusiveDefaultMaxParams)
	opts.MaxEndpoints = intrusiveClampCap(opts.MaxEndpoints, intrusiveDefaultMaxEndpoints)

	return &IntrusiveScanner{
		base:       u,
		req:        req,
		opts:       opts,
		budget:     intrusiveMaxTotalRequests,
		timeBudget: intrusiveTimeMaxRequests,
		timeFloor:  intrusiveTimeFloor,
	}, nil
}

// Enabled returns the names of the probe families this scanner is configured to
// run, in a fixed order, so a CLI can report them honestly.
//
// It reflects the IntrusiveOptions only and performs no network I/O: whether
// the core.Requester's intrusive opt-in also allows a family is discovered at scan
// time, never here. With no option set it returns an empty slice.
func (i *IntrusiveScanner) Enabled() []string {
	if i == nil {
		return []string{}
	}
	names := make([]string, 0, 13)
	if i.opts.CRLFInjection {
		names = append(names, intrusiveProbeCRLF)
	}
	if i.opts.BooleanSQLi {
		names = append(names, intrusiveProbeBooleanSQLi)
	}
	if i.opts.TimeBasedSQLi {
		names = append(names, intrusiveProbeTimeSQLi)
	}
	if i.opts.PathTraversal {
		names = append(names, intrusiveProbeTraversal)
	}
	if i.opts.SSRFIndicators {
		names = append(names, intrusiveProbeSSRF)
	}
	if i.opts.SSTI {
		names = append(names, intrusiveProbeSSTI)
	}
	if i.opts.CommandInjection {
		names = append(names, intrusiveProbeCmdInj)
	}
	if i.opts.XXE {
		names = append(names, intrusiveProbeXXE)
	}
	if i.opts.LDAPInjection {
		names = append(names, intrusiveProbeLDAP)
	}
	if i.opts.XPathInjection {
		names = append(names, intrusiveProbeXPath)
	}
	if i.opts.NoSQLInjection {
		names = append(names, intrusiveProbeNoSQL)
	}
	if i.opts.HostHeader {
		names = append(names, intrusiveProbeHostHeader)
	}
	if i.opts.WriteMethodProbes {
		names = append(names, intrusiveProbeWriteMethod)
	}
	return names
}

// ScanAll runs every enabled probe family and returns the findings in a
// deterministic order: endpoint order, then probe family, then parameter order.
//
// It returns an empty (never nil) slice when nothing is enabled, and never
// panics: a refusal from the core.Requester, a dead context or a transport error all
// simply produce no findings.
func (i *IntrusiveScanner) ScanAll(ctx context.Context) []Vulnerability {
	findings := []Vulnerability{}
	if i == nil || i.req == nil || i.base == nil {
		return findings
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(i.Enabled()) == 0 || ctx.Err() != nil {
		return findings
	}
	needsBaseline := i.needsBaseline()
	for _, ep := range i.endpoints() {
		if i.gateClosed || ctx.Err() != nil {
			break
		}
		if needsBaseline {
			if noisy, _ := i.isNoisyBaseline(ctx, ep); noisy {
				// Baseline response fingerprinting (status + entropy + structural
				// diff): unstable/noisy endpoints make differential vuln checks
				// unreliable, so fail closed to avoid false positives.
				continue
			}
		}
		findings = append(findings, i.scanCRLFInjection(ctx, ep)...)
		findings = append(findings, i.scanBooleanSQLi(ctx, ep)...)
		findings = append(findings, i.scanTimeBasedSQLi(ctx, ep)...)
		findings = append(findings, i.scanPathTraversal(ctx, ep)...)
		findings = append(findings, i.scanSSRFIndicators(ctx, ep)...)
		findings = append(findings, i.scanSSTI(ctx, ep)...)
		findings = append(findings, i.scanCommandInjection(ctx, ep)...)
		findings = append(findings, i.scanXXE(ctx, ep)...)
		findings = append(findings, i.scanLDAPInjection(ctx, ep)...)
		findings = append(findings, i.scanXPathInjection(ctx, ep)...)
		findings = append(findings, i.scanNoSQLInjection(ctx, ep)...)
		findings = append(findings, i.scanHostHeader(ctx, ep)...)
	}
	if !i.gateClosed && ctx.Err() == nil && i.opts.WriteMethodProbes {
		findings = append(findings, i.scanWriteMethods(ctx)...)
	}
	return findings
}

func (i *IntrusiveScanner) needsBaseline() bool {
	o := i.opts
	return o.CRLFInjection || o.BooleanSQLi || o.TimeBasedSQLi || o.PathTraversal ||
		o.SSRFIndicators || o.SSTI || o.CommandInjection || o.XXE ||
		o.LDAPInjection || o.XPathInjection || o.NoSQLInjection || o.HostHeader
}

// isNoisyBaseline fetches the endpoint twice (no payload) and reports whether
// the baseline response is too unstable for differential vuln/logic checks.
func (i *IntrusiveScanner) isNoisyBaseline(ctx context.Context, ep intrusiveEndpoint) (bool, string) {
	a, ok1 := i.fetch(ctx, http.MethodGet, ep.asIs(), nil, 0)
	b, ok2 := i.fetch(ctx, http.MethodGet, ep.asIs(), nil, 0)
	if !ok1 || !ok2 {
		return true, "baseline unavailable"
	}
	fa := FingerprintResponse(a.status, a.body)
	fb := FingerprintResponse(b.status, b.body)
	n := EvaluateBaseline(fa, fb)
	return n.Noisy, n.Reason
}

// ── endpoint and parameter model ─────────────────────────────────────────────

// intrusiveParam is one query parameter, kept in both decoded and raw form so a
// probe can rebuild a request that differs from the original in exactly one
// value, byte for byte, everywhere else.
type intrusiveParam struct {
	name     string // decoded name, used for reporting and the SSRF filter
	value    string // decoded value, the thing payloads are appended to
	rawName  string // the key exactly as it appeared
	rawPair  string // the whole "key=value" exactly as it appeared
	rawValue string // the value exactly as it appeared
}

// intrusiveEndpoint is one URL to probe. base never carries a query; rawQuery
// is the original query, rawPairs is every original pair in order, and params is
// a prefix of rawPairs capped by MaxParams, so a request rebuilt through
// withPairRawValue still carries every original parameter.
type intrusiveEndpoint struct {
	base     string
	rawQuery string
	rawPairs []string
	all      []intrusiveParam
	params   []intrusiveParam
}

// asIs returns the endpoint URL exactly as configured (no injected payload).
func (ep intrusiveEndpoint) asIs() string {
	if ep.rawQuery == "" {
		return ep.base
	}
	return ep.base + "?" + ep.rawQuery
}

// withPairRawValue rebuilds the endpoint URL with one parameter's raw value
// replaced by rawValue. Every other parameter keeps its original raw bytes.
func (ep intrusiveEndpoint) withPairRawValue(idx int, rawValue string) string {
	if idx < 0 || idx >= len(ep.params) || idx >= len(ep.rawPairs) {
		return ep.asIs()
	}
	pairs := make([]string, len(ep.rawPairs))
	copy(pairs, ep.rawPairs)
	pairs[idx] = ep.params[idx].rawName + "=" + rawValue
	return ep.base + "?" + strings.Join(pairs, "&")
}

// withPathSegment appends a raw path segment to the endpoint path.
func (ep intrusiveEndpoint) withPathSegment(segment string) string {
	return strings.TrimSuffix(ep.base, "/") + "/" + segment
}

// endpoints returns the endpoints to probe: the base URL first, then every
// URL-shaped parameter whose value is a same-origin absolute path. A candidate
// whose parsed value carries a scheme or a host is skipped, so an endpoint can
// never leave the base origin — that is rule 1, enforced structurally.
func (i *IntrusiveScanner) endpoints() []intrusiveEndpoint {
	out := []intrusiveEndpoint{}
	base := i.endpointFromURL(i.base)
	out = append(out, base)
	seen := map[string]bool{base.asIs(): true}
	for _, p := range base.all {
		if len(out) >= i.opts.MaxEndpoints {
			break
		}
		if !intrusiveSSRFParamRe.MatchString(p.name) {
			continue
		}
		ref, err := url.Parse(p.value)
		if err != nil || ref == nil {
			continue
		}
		// Same origin or nothing: no scheme, no host, no userinfo.
		if ref.Scheme != "" || ref.Host != "" || ref.User != nil {
			continue
		}
		if !strings.HasPrefix(ref.Path, "/") {
			continue
		}
		cand := &url.URL{
			Scheme:   i.base.Scheme,
			Host:     i.base.Host,
			Path:     ref.Path,
			RawQuery: ref.RawQuery,
		}
		ep := i.endpointFromURL(cand)
		if seen[ep.asIs()] {
			continue
		}
		seen[ep.asIs()] = true
		out = append(out, ep)
	}
	if len(out) > i.opts.MaxEndpoints {
		out = out[:i.opts.MaxEndpoints]
	}
	return out
}

func (i *IntrusiveScanner) endpointFromURL(u *url.URL) intrusiveEndpoint {
	escPath := u.EscapedPath()
	if escPath == "" {
		escPath = "/"
	}
	all := intrusiveParseQuery(u.RawQuery)
	params := all
	if len(params) > i.opts.MaxParams {
		params = all[:i.opts.MaxParams]
	}
	rawPairs := make([]string, len(all))
	for idx, p := range all {
		rawPairs[idx] = p.rawPair
	}
	return intrusiveEndpoint{
		base:     u.Scheme + "://" + u.Host + escPath,
		rawQuery: u.RawQuery,
		rawPairs: rawPairs,
		all:      all,
		params:   params,
	}
}

// intrusiveParseQuery splits a raw query in order, keeping the raw bytes of
// every pair. Map-based url.ParseQuery would destroy the order and make a scan
// non-reproducible.
func intrusiveParseQuery(rawQuery string) []intrusiveParam {
	if rawQuery == "" {
		return []intrusiveParam{}
	}
	out := []intrusiveParam{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		rawName, rawValue := pair, ""
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			rawName, rawValue = pair[:eq], pair[eq+1:]
		}
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			name = rawName
		}
		if name == "" {
			continue
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			value = rawValue
		}
		out = append(out, intrusiveParam{
			name:     name,
			value:    value,
			rawName:  rawName,
			rawPair:  pair,
			rawValue: rawValue,
		})
	}
	return out
}

// ── the one place this file talks to the core.Requester ───────────────────────────

// intrusiveSnapshot is a fully read, already closed response.
type intrusiveSnapshot struct {
	status int
	header http.Header
	body   []byte
	length int
	hash   string
}

// hasHeaderFold reports whether the response carries a header with this name,
// ignoring case.
func (s intrusiveSnapshot) hasHeaderFold(name string) bool {
	for k, vs := range s.header {
		if !strings.EqualFold(k, name) || len(vs) == 0 {
			continue
		}
		for _, v := range vs {
			if v != "" {
				return true
			}
		}
	}
	return false
}

// hasSplitLocation reports whether the response carries more than one Location
// header (the classic observable of a split redirect target), or a Location
// value that still contains a raw CR or LF.
func (s intrusiveSnapshot) hasSplitLocation() bool {
	locs := s.header.Values("Location")
	if len(locs) > 1 {
		return true
	}
	for _, v := range locs {
		if strings.ContainsAny(v, "\r\n") {
			return true
		}
	}
	return false
}

// containsFold reports whether the body contains any of the needles,
// case-insensitively, and returns the needle that matched.
func (s intrusiveSnapshot) containsFold(needles []string) string {
	if len(s.body) == 0 {
		return ""
	}
	haystack := strings.ToLower(string(s.body))
	for _, n := range needles {
		if n == "" {
			continue
		}
		if strings.Contains(haystack, strings.ToLower(n)) {
			return n
		}
	}
	return ""
}

// intrusiveReqOpt carries per-request overrides for fetch. The zero value
// keeps the defaults: form content type for a body, the URL's own host.
type intrusiveReqOpt struct {
	contentType string
	host        string
}

// fetch is the only function in this file that touches the network. It applies,
// in order: the core.Requester's intrusive opt-in (before the request is built!), the
// local budget, and a bounded body read that always closes the response.
//
// The second result is false whenever nothing usable came back: the caller
// skips the probe and reports nothing rather than guessing.
func (i *IntrusiveScanner) fetch(ctx context.Context, method, rawURL string, body []byte, limit int64, opts ...intrusiveReqOpt) (intrusiveSnapshot, bool) {
	empty := intrusiveSnapshot{}
	if i == nil || i.req == nil || i.gateClosed {
		return empty, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return empty, false
	}
	// Rule: activating a family requires BOTH the scanner option and the
	// core.Requester's intrusive opt-in. Ask before building anything.
	if err := i.req.Check(ctx, method, rawURL, true); err != nil {
		if errors.Is(err, core.ErrIntrusiveDisabled) || errors.Is(err, core.ErrOutOfScope) {
			// Structural refusal: this core.Requester will never allow intrusive
			// work for this target, so stop asking.
			i.gateClosed = true
		}
		return empty, false
	}
	if i.budget <= 0 {
		return empty, false
	}
	i.budget--

	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return empty, false
	}
	var opt intrusiveReqOpt
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.host != "" {
		// The connection still goes to the authorized URL host; only the
		// virtual-host routing (and whatever the app builds from it) changes.
		httpReq.Host = opt.host
	}
	if len(body) > 0 {
		// Probe bodies are empty except for the form and XML carriers, which
		// carry exactly one parameter or one entity and nothing else.
		ct := intrusiveFormContentType
		if opt.contentType != "" {
			ct = opt.contentType
		}
		httpReq.Header.Set("Content-Type", ct)
		httpReq.ContentLength = int64(len(body))
	}
	// User-Agent is deliberately not set here: identification policy belongs to
	// the core.Requester (Guard sets core.ScannerUserAgent).

	resp, err := i.req.Do(httpReq)
	if err != nil || resp == nil {
		return empty, false
	}
	raw, _ := core.ReadBody(resp, limit) // core.ReadBody always closes the body
	return intrusiveSnapshot{
		status: resp.StatusCode,
		header: resp.Header,
		body:   raw,
		length: len(raw),
		hash:   intrusiveSHA256Hex(raw),
	}, true
}

// intrusiveMaterialBodyDelta reports whether two responses differ materially:
// different SHA-256 AND a length difference above intrusiveLengthDeltaPercent
// of the longer response. It also returns the observed percentage.
func intrusiveMaterialBodyDelta(a, b intrusiveSnapshot) (bool, int) {
	if a.hash == b.hash {
		return false, 0
	}
	longest := a.length
	if b.length > longest {
		longest = b.length
	}
	if longest == 0 {
		return false, 0
	}
	delta := a.length - b.length
	if delta < 0 {
		delta = -delta
	}
	pct := delta * 100 / longest
	return pct > intrusiveLengthDeltaPercent, pct
}

func intrusiveSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// intrusiveClampCap maps a non-positive cap to its default.
func intrusiveClampCap(given, def int) int {
	if given <= 0 {
		return def
	}
	return given
}

// intrusiveRandToken returns n lowercase hex characters drawn from
// crypto/rand. It never panics: if the platform RNG fails it falls back to a
// time-derived token, which is still unpredictable enough for a probe path and
// still unique per run.
func intrusiveRandToken(n int) string {
	if n <= 0 {
		return ""
	}
	buf := make([]byte, (n+1)/2)
	if _, err := rand.Read(buf); err != nil {
		return strings.ToLower(fmt.Sprintf("%x", time.Now().UnixNano()) + strings.Repeat("0", n))[:n]
	}
	return hex.EncodeToString(buf)[:n]
}

// intrusiveRandOperand returns a two-digit operand in
// [intrusiveSSTIMinOperand, intrusiveSSTIMaxOperand] drawn from crypto/rand, so
// a WAF or a cached page cannot pre-contain the product. Like
// intrusiveRandToken it never panics: a broken platform RNG falls back to a
// time-derived value, which is still unpredictable enough for a probe.
func intrusiveRandOperand() int {
	span := intrusiveSSTIMaxOperand - intrusiveSSTIMinOperand + 1
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return intrusiveSSTIMinOperand + int(time.Now().UnixNano()%int64(span))
	}
	return intrusiveSSTIMinOperand + int(b[0])%span
}

// intrusiveIsASCIIDigit reports whether b is an ASCII decimal digit.
func intrusiveIsASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// intrusiveBodyHasNumber reports whether body contains number as a STANDALONE
// decimal number, i.e. not embedded in a longer digit run. A template that
// evaluates {{a*b}} emits the exact product, while page ids and timestamps that
// merely contain those digits are rejected.
func intrusiveBodyHasNumber(body []byte, number string) bool {
	if number == "" || len(body) == 0 {
		return false
	}
	needle := []byte(number)
	for start := 0; start < len(body); {
		idx := bytes.Index(body[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !intrusiveIsASCIIDigit(body[pos-1])
		rightOK := end == len(body) || !intrusiveIsASCIIDigit(body[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

// intrusiveDrawProduct returns a random "a*b" expression and its product such
// that the product does not already appear in baseline. It fails closed when
// every resample collides with a number the page already shows: nothing could
// then be concluded from the request.
func intrusiveDrawProduct(baseline []byte) (string, string, bool) {
	for tries := 0; tries <= intrusiveProductResamples; tries++ {
		a, b := intrusiveRandOperand(), intrusiveRandOperand()
		expr := strconv.Itoa(a) + "*" + strconv.Itoa(b)
		product := strconv.Itoa(a * b)
		if !intrusiveBodyHasNumber(baseline, product) {
			return expr, product, true
		}
	}
	return "", "", false
}

// ── finding construction ─────────────────────────────────────────────────────

// nextVulnID returns the run-scoped ID source for this intrusive scanner.
func (i *IntrusiveScanner) nextVulnID(prefix string) string {
	return i.ids.next(prefix)
}

// intrusiveEvidence formats the confidence prefix the report relies on,
// because Vulnerability has no Confidence field.
func intrusiveEvidence(confidence, detail string) string {
	return "confidence=" + confidence + "; " + detail
}

type intrusiveFindingSpec struct {
	title       string
	severity    string
	category    string
	cvss        float64
	cwe         string
	url         string
	parameter   string
	evidence    string
	impact      string
	remediation string
	references  []string
	poc         string
}

func (s intrusiveFindingSpec) build(nextID func(string) string) Vulnerability {
	return Vulnerability{
		ID:          nextID(intrusiveIDPrefix),
		Title:       s.title,
		Severity:    s.severity,
		Category:    s.category,
		CVSS:        s.cvss,
		CWE:         s.cwe,
		URL:         s.url,
		Parameter:   s.parameter,
		Evidence:    s.evidence,
		Impact:      s.impact,
		Remediation: s.remediation,
		References:  s.references,
		PoC:         s.poc,
	}
}
