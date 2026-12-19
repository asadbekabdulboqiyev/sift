package shield

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/siem"
)

const (
	defaultMaxBodyBytes   int64 = 1 << 20 // 1 MiB
	defaultBurstWindow          = 250 * time.Millisecond
	defaultBurstThreshold       = 4
	defaultActor                = "sift-shield"
	maxBurstKeys                = 4096
)

var defaultSpendPaths = []string{
	"/transfer", "/payment", "/pay", "/withdraw", "/spend", "/transaction", "/charge", "/refund",
}

// Config configures the gateway. The zero value is not usable: Upstream is
// required. Every other field has a safe default documented inline.
type Config struct {
	Upstream       *url.URL       // required
	Client         *http.Client   // optional; default http.DefaultClient
	AuditPath      string         // optional; empty disables the file trail
	SIEM           siem.EventSink // optional; nil disables SIEM
	MaxBodyBytes   int64          // optional; default 1 MiB (0 => default)
	BurstWindow    time.Duration  // optional; default 250ms
	BurstThreshold int            // optional; default 4 requests per window on a spend path
	SpendPaths     []string       // optional; default suffixes: /transfer, /payment, /pay, /withdraw, /spend, /transaction, /charge, /refund
	Actor          string         // optional; audit actor label, default "sift-shield"
}

// Counters is the telemetry snapshot served to the CISO console. It is a
// plain JSON struct so the status file and /api/shield/status agree exactly.
type Counters struct {
	RequestsInspected int64 `json:"requests_inspected"`
	ThreatsBlocked    int64 `json:"threats_blocked"`
	RaceBurstsBlocked int64 `json:"race_bursts_blocked"`
	ActivePolicies    int64 `json:"active_policies"`
}

// Status is the published gateway snapshot: counters plus where the gateway
// is listening and what it protects. Written atomically by WriteStatus.
type Status struct {
	Running   bool      `json:"running"`
	Listen    string    `json:"listen,omitempty"`
	Upstream  string    `json:"upstream,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	Counters
}

// Gateway is the inline API protection gateway. It implements http.Handler:
// point a reverse proxy listener at it and every request is inspected before
// it reaches the upstream.
type Gateway struct {
	upstream *url.URL
	client   *http.Client
	audit    *authz.Log
	siem     siem.EventSink

	maxBodyBytes   int64
	burstWindow    time.Duration
	burstThreshold int
	spendPaths     []string
	actor          string

	requestsInspected atomic.Int64
	threatsBlocked    atomic.Int64
	raceBurstsBlocked atomic.Int64

	burstMu sync.Mutex
	bursts  map[string]*burstState
}

type burstState struct {
	times    []time.Time
	lastSeen time.Time
}

var (
	sqliRe = regexp.MustCompile(`(?i)(` +
		`(?:'|")?\s*(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+` +
		`|\bunion\s+select\b` +
		`|\b(?:sleep|benchmark|pg_sleep)\s*\(` +
		`|;\s*(?:drop|delete|update|insert)\s+` +
		`|\binformation_schema\b` +
		`|--\s` +
		`)`)

	sstiRe = regexp.MustCompile(`(\{\{.*?\}\}|\$\{.*?\}|<%=? .*?%>|#\{.*?\})`)

	// bearer JWT: 3 base64url segments (signature may be empty for alg:none).
	jwtRe = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)`)
)

// New builds a gateway for cfg. Upstream must be an absolute http(s) URL; an
// AuditPath opens the hash-chained trail (and Close releases it).
func New(cfg Config) (*Gateway, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("shield: upstream is required")
	}
	if cfg.Upstream.Scheme != "http" && cfg.Upstream.Scheme != "https" {
		return nil, fmt.Errorf("shield: upstream scheme must be http or https, got %q", cfg.Upstream.Scheme)
	}
	if cfg.Upstream.Host == "" {
		return nil, errors.New("shield: upstream host is required")
	}
	g := &Gateway{
		upstream:       cloneURL(cfg.Upstream),
		client:         cfg.Client,
		siem:           cfg.SIEM,
		maxBodyBytes:   cfg.MaxBodyBytes,
		burstWindow:    cfg.BurstWindow,
		burstThreshold: cfg.BurstThreshold,
		spendPaths:     append([]string(nil), cfg.SpendPaths...),
		actor:          strings.TrimSpace(cfg.Actor),
		bursts:         make(map[string]*burstState),
	}
	if g.client == nil {
		g.client = http.DefaultClient
	}
	if g.maxBodyBytes <= 0 {
		g.maxBodyBytes = defaultMaxBodyBytes
	}
	if g.burstWindow <= 0 {
		g.burstWindow = defaultBurstWindow
	}
	if g.burstThreshold <= 0 {
		g.burstThreshold = defaultBurstThreshold
	}
	if len(g.spendPaths) == 0 {
		g.spendPaths = append([]string(nil), defaultSpendPaths...)
	}
	if g.actor == "" {
		g.actor = defaultActor
	}
	if strings.TrimSpace(cfg.AuditPath) != "" {
		l, err := authz.Open(cfg.AuditPath)
		if err != nil {
			return nil, fmt.Errorf("shield: open audit log: %w", err)
		}
		g.audit = l
	}
	// Ensure client does not follow redirects (pass through).
	g.client = cloneClientNoRedirect(g.client)
	return g, nil
}

func cloneURL(u *url.URL) *url.URL {
	c := *u
	return &c
}

func cloneClientNoRedirect(c *http.Client) *http.Client {
	if c == nil {
		c = http.DefaultClient
	}
	cp := *c
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

// Counters returns the live telemetry snapshot.
func (g *Gateway) Counters() Counters {
	return Counters{
		RequestsInspected: g.requestsInspected.Load(),
		ThreatsBlocked:    g.threatsBlocked.Load(),
		RaceBurstsBlocked: g.raceBurstsBlocked.Load(),
		ActivePolicies:    6,
	}
}

// Close releases the resources the gateway owns (the audit log). It is safe
// to call once; the gateway keeps serving afterwards but stops auditing.
func (g *Gateway) Close() error {
	if g.audit != nil {
		return g.audit.Close()
	}
	return nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clientIP := remoteIP(r.RemoteAddr)
	path := r.URL.Path
	rawQuery := r.URL.RawQuery

	body, tooLarge, err := readBodyLimited(r.Body, g.maxBodyBytes)
	if err != nil {
		g.writeUpstreamError(w)
		return
	}
	// Restore body for proxy regardless (even on block we don't forward, but keep consistent).
	r.Body = io.NopCloser(bytes.NewReader(body))

	if tooLarge {
		g.block(w, r, clientIP, "oversized-body", http.StatusRequestEntityTooLarge, "request body exceeds limit")
		return
	}

	// Race burst check (spend paths only)
	if g.isSpendPath(path) {
		if g.checkBurst(clientIP, r.Method, path) {
			g.block(w, r, clientIP, "race-burst", http.StatusTooManyRequests, "spend-path burst exceeded threshold")
			return
		}
	}

	// Build inspection surface.
	decodedQuery := decodeQueryOnce(rawQuery)
	headers := pickHeaders(r.Header)
	bodyText := bodyInspectionText(r.Header.Get("Content-Type"), body)

	// jwt-none (inspect headers, especially Authorization; also query/body just in case)
	if rule, reason, ok := g.checkJWTNone(headers, decodedQuery, bodyText); ok {
		g.block(w, r, clientIP, rule, http.StatusForbidden, reason)
		return
	}
	// path traversal
	if hasTraversal(path) || hasTraversal(decodedQuery) {
		g.block(w, r, clientIP, "path-traversal", http.StatusForbidden, "path traversal sequence detected")
		return
	}
	// sqli
	if sqliRe.MatchString(decodedQuery) || sqliRe.MatchString(path) || sqliRe.MatchString(bodyText) || headerSliceHasMatch(headers, sqliRe) {
		g.block(w, r, clientIP, "sqli", http.StatusForbidden, "SQL injection pattern detected")
		return
	}
	// ssti
	if sstiRe.MatchString(decodedQuery) || sstiRe.MatchString(bodyText) || headerSliceHasMatch(headers, sstiRe) {
		g.block(w, r, clientIP, "ssti", http.StatusForbidden, "template injection pattern detected")
		return
	}
	// mass assignment (top-level JSON object keys)
	if hasMassAssignment(r.Header.Get("Content-Type"), body) {
		g.block(w, r, clientIP, "mass-assignment", http.StatusForbidden, "privileged field in top-level JSON object")
		return
	}

	g.requestsInspected.Add(1)
	g.proxy(w, r, body)
}

func (g *Gateway) proxy(w http.ResponseWriter, r *http.Request, body []byte) {
	outURL := g.upstream.ResolveReference(&url.URL{Path: singleJoiningSlash(g.upstream.Path, r.URL.Path), RawQuery: r.URL.RawQuery})
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(body))
	if err != nil {
		g.writeUpstreamError(w)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	stripHopByHop(outReq.Header)
	// Host should be upstream host
	outReq.Host = g.upstream.Host
	// X-Forwarded headers
	clientIP := remoteIP(r.RemoteAddr)
	appendXFF(outReq.Header, clientIP)
	if prior := r.Host; prior != "" {
		outReq.Header.Set("X-Forwarded-Host", prior)
	}
	if r.TLS != nil {
		outReq.Header.Set("X-Forwarded-Proto", "https")
	} else {
		outReq.Header.Set("X-Forwarded-Proto", "http")
	}
	outReq.ContentLength = int64(len(body))
	outReq.Body = io.NopCloser(bytes.NewReader(body))
	outReq.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }

	// #nosec G704 -- the upstream is operator-configured (CLI flag), not request input.
	resp, err := g.client.Do(outReq)
	if err != nil {
		g.writeUpstreamError(w)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	copyResponseHeaders(w.Header(), resp.Header)
	stripHopByHop(w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (g *Gateway) block(w http.ResponseWriter, r *http.Request, clientIP, rule string, status int, reason string) {
	id := newShieldID()
	g.threatsBlocked.Add(1)
	if rule == "race-burst" {
		g.raceBurstsBlocked.Add(1)
	}

	// Audit + SIEM (synchronous for determinism; audit is a local append).
	g.recordBlock(r, clientIP, rule, reason, id)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Sift-Shield-Id", id)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":     "sift shield: " + rule + " blocked",
		"shield_id": id,
	})
}

func (g *Gateway) recordBlock(r *http.Request, clientIP, rule, reason, id string) {
	cleanPath := r.URL.Path
	hostPath := cleanTarget(r.Host, cleanPath)

	if g.audit != nil {
		entry := authz.Entry{
			Actor:   g.actor,
			Action:  "shield.block",
			Targets: []string{hostPath},
			Class:   "shield",
			Allowed: false,
			Rule:    rule,
			Reason:  reason,
			IPs:     []string{clientIP},
		}
		if _, err := g.audit.Append(entry); err != nil {
			log.Printf("sift shield: audit append: %v", err)
		}
	}
	if g.siem != nil {
		ev := siem.Event{
			Timestamp: time.Now().UTC(),
			Source:    "sift.shield",
			Severity:  severityForRule(rule),
			Message:   rule + " blocked",
			Fields: map[string]string{
				"rule":      rule,
				"method":    r.Method,
				"path":      cleanPath,
				"shield_id": id,
				"client_ip": clientIP,
			},
		}
		// Emit is non-blocking for our Notifier/Sink; Syslog/Dispatcher implement it too.
		if err := g.siem.Emit(context.Background(), ev); err != nil {
			log.Printf("sift shield: siem emit: %v", err)
		}
	}
}

func severityForRule(rule string) string {
	switch rule {
	case "race-burst", "jwt-none", "mass-assignment":
		return "high"
	default:
		return "medium"
	}
}

func (g *Gateway) writeUpstreamError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "sift shield: upstream unavailable"})
}

func (g *Gateway) isSpendPath(path string) bool {
	lower := strings.ToLower(path)
	for _, p := range g.spendPaths {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func (g *Gateway) checkBurst(clientIP, method, path string) bool {
	key := clientIP + "\x00" + strings.ToUpper(method) + "\x00" + path
	now := time.Now()

	g.burstMu.Lock()
	defer g.burstMu.Unlock()

	st := g.bursts[key]
	if st == nil {
		st = &burstState{}
		g.bursts[key] = st
	}
	st.lastSeen = now
	// prune old timestamps
	cutoff := now.Add(-g.burstWindow)
	kept := st.times[:0]
	for _, t := range st.times {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	st.times = kept

	// bound map size
	if len(g.bursts) > maxBurstKeys {
		g.pruneBurstLocked(now)
	}

	return len(st.times) > g.burstThreshold
}

func (g *Gateway) pruneBurstLocked(now time.Time) {
	cutoff := now.Add(-2 * g.burstWindow)
	// first pass: drop stale
	for k, st := range g.bursts {
		if st.lastSeen.Before(cutoff) {
			delete(g.bursts, k)
		}
	}
	if len(g.bursts) <= maxBurstKeys {
		return
	}
	// second pass: evict oldest-seen until within cap
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(g.bursts))
	for k, st := range g.bursts {
		all = append(all, kv{k: k, t: st.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for i := 0; len(g.bursts) > maxBurstKeys && i < len(all); i++ {
		delete(g.bursts, all[i].k)
	}
}

func readBodyLimited(rc io.ReadCloser, max int64) ([]byte, bool, error) {
	if rc == nil {
		return nil, false, nil
	}
	defer func() { _ = rc.Close() }()
	lr := io.LimitReader(rc, max+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return nil, true, nil
	}
	return b, false, nil
}

func pickHeaders(h http.Header) []string {
	keys := []string{"Authorization", "Cookie", "X-Api-Key", "Referer"}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, h.Values(k)...)
	}
	return out
}

func headerSliceHasMatch(headers []string, re *regexp.Regexp) bool {
	for _, v := range headers {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func decodeQueryOnce(q string) string {
	// URL-decode once; if it fails, return original.
	dec, err := url.QueryUnescape(q)
	if err != nil {
		return q
	}
	return dec
}

func bodyInspectionText(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	ct := strings.ToLower(contentType)
	// For JSON, extract keys and string values.
	if strings.Contains(ct, "application/json") || looksLikeJSON(body) {
		if s := extractJSONStrings(body); s != "" {
			return s
		}
	}
	// For form bodies or others, parse form values when possible.
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(string(body)); err == nil {
			var parts []string
			for k, vs := range vals {
				parts = append(parts, k)
				parts = append(parts, vs...)
			}
			return strings.Join(parts, "\n")
		}
	}
	// Fallback: return as string (bounded by max body already).
	return string(body)
}

func looksLikeJSON(body []byte) bool {
	trim := bytes.TrimSpace(body)
	return len(trim) > 0 && (trim[0] == '{' || trim[0] == '[')
}

func extractJSONStrings(body []byte) string {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return string(body)
	}
	var parts []string
	collectStrings(v, &parts)
	return strings.Join(parts, "\n")
}

func collectStrings(v any, parts *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			*parts = append(*parts, k)
			collectStrings(val, parts)
		}
	case []any:
		for _, it := range t {
			collectStrings(it, parts)
		}
	case string:
		*parts = append(*parts, t)
	case json.Number:
		*parts = append(*parts, t.String())
	case bool:
		if t {
			*parts = append(*parts, "true")
		} else {
			*parts = append(*parts, "false")
		}
	}
}

func hasTraversal(s string) bool {
	lower := strings.ToLower(s)
	patterns := []string{
		"../", "..\\", "..%2f", "..%5c", "%2e%2e%2f", "%2e%2e/", "%2e%2e%5c", "%2e%2e\\",
		"..%252f", "%252e%252e%252f", "%252e%252e/", "..%c0%af", "..%c1%9c",
	}
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	// also catch plain ".." as a path segment in common encodings
	if strings.Contains(lower, "%2e%2e") && (strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "/") || strings.Contains(lower, "\\")) {
		return true
	}
	return false
}

func (g *Gateway) checkJWTNone(headers []string, decodedQuery, bodyText string) (string, string, bool) {
	// Inspect headers (especially Authorization), query and body text.
	candidates := make([]string, 0, len(headers)+2)
	candidates = append(candidates, headers...)
	candidates = append(candidates, decodedQuery, bodyText)
	for _, s := range candidates {
		matches := jwtRe.FindAllStringSubmatch(s, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			headerSeg := m[1]
			// decode base64url header
			decoded, err := base64.RawURLEncoding.DecodeString(headerSeg)
			if err != nil {
				// try padded
				decoded, err = base64.URLEncoding.DecodeString(padBase64(headerSeg))
				if err != nil {
					continue
				}
			}
			var hdr map[string]any
			if err := json.Unmarshal(decoded, &hdr); err != nil {
				continue
			}
			alg, _ := hdr["alg"].(string)
			if strings.EqualFold(strings.TrimSpace(alg), "none") {
				return "jwt-none", "JWT alg:none token detected", true
			}
		}
	}
	return "", "", false
}

func padBase64(s string) string {
	switch len(s) % 4 {
	case 2:
		return s + "=="
	case 3:
		return s + "="
	default:
		return s
	}
}

func hasMassAssignment(contentType string, body []byte) bool {
	trim := bytes.TrimSpace(body)
	if len(trim) == 0 || trim[0] != '{' {
		// Only top-level JSON object as per spec (strict for false-positive safety)
		// Still allow if content-type is json but body starts with object.
		if !strings.Contains(strings.ToLower(contentType), "application/json") {
			return false
		}
		if len(trim) == 0 || trim[0] != '{' {
			return false
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trim, &obj); err != nil {
		return false
	}
	for k := range obj {
		if isPrivilegedField(k) {
			return true
		}
	}
	return false
}

func isPrivilegedField(key string) bool {
	n := normalizeFieldName(key)
	switch n {
	case "isadmin", "role", "balance":
		return true
	default:
		return false
	}
}

func normalizeFieldName(s string) string {
	// lower-case and remove _ and - separators for case-insensitive matching.
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '_' || r == '-' {
			continue
		}
		b.WriteRune(toLowerRune(r))
	}
	return b.String()
}

func toLowerRune(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

func newShieldID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// fallback to time-based (should not happen)
		return fmt.Sprintf("shld-%x", time.Now().UnixNano())
	}
	return "shld-" + hex.EncodeToString(b[:])
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	if remoteAddr == "" {
		return "unknown"
	}
	// might be raw ip
	return remoteAddr
}

func cleanTarget(host, path string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return path
	}
	if path == "" {
		path = "/"
	}
	return host + path
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if b == "" {
			return a
		}
		return a + "/" + b
	}
	return a + b
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te", // canonicalized
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHop(h http.Header) {
	// Remove headers named by Connection header too.
	for _, f := range h["Connection"] {
		for _, sf := range strings.Split(f, ",") {
			if sf = strings.TrimSpace(sf); sf != "" {
				h.Del(sf)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func appendXFF(h http.Header, clientIP string) {
	if clientIP == "" {
		return
	}
	prior := h.Get("X-Forwarded-For")
	if prior == "" {
		h.Set("X-Forwarded-For", clientIP)
	} else {
		h.Set("X-Forwarded-For", prior+", "+clientIP)
	}
}

// Status persistence

// WriteStatus publishes st to path atomically (temp file, fsync, rename),
// mode 0600: readers never see a half-written snapshot.
func WriteStatus(path string, st Status) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("shield: status path is empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("shield: mkdir status dir: %w", err)
	}
	b, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("shield: marshal status: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".shield-status-*.tmp")
	if err != nil {
		return fmt.Errorf("shield: create temp status: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("shield: chmod temp status: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("shield: write temp status: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("shield: sync temp status: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("shield: close temp status: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("shield: rename status: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		// non-fatal on some FS, but try
		_ = err
	}
	ok = true
	return nil
}

// ReadStatus returns the last published snapshot. ok is false when the file
// is missing, unreadable or corrupt - callers treat that as "gateway not
// running" rather than an error.
func ReadStatus(path string) (Status, bool) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Status{}, false
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return Status{}, false
	}
	return st, true
}
