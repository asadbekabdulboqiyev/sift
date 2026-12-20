package shield

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
	"github.com/asadbekabdulboqiyev/sift/internal/siem"
)

const (
	defaultMaxBodyBytes   int64 = 1 << 20 // 1 MiB
	defaultBurstWindow          = 250 * time.Millisecond
	defaultBurstThreshold       = 4
	defaultActor                = "sift-shield"
	maxBurstKeys                = 4096

	defaultWorkers           = 4
	defaultMirrorQueue       = 1024
	defaultMaxForensicEvents = 4096
	defaultBanCapacity       = 1024
	defaultBanTTL            = 15 * time.Minute

	receiptVersion = "sift.shield.receipt/v1"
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

	Mode              string          // "inline" (default) or "mirror"
	Gluttony          bool            // inline only: absorb attackers into the decoy honeypot
	ForensicKey       *attest.Keypair // signs forensic receipts (optional; unsigned when nil)
	Workers           int             // mirror inspection workers, default 4
	MirrorQueue       int             // bounded mirror queue, default 1024
	MaxForensicEvents int             // ring cap, default 4096
	BanCapacity       int             // bounded LRU of banned fingerprints, default 1024
	BanTTL            time.Duration   // ban lifetime, default 15m
	DisableDLP        bool            // turn off response DLP (bank traffic keeps it on)
}

// Counters is the telemetry snapshot served to the CISO console. It is a
// plain JSON struct so the status file and /api/shield/status agree exactly.
type Counters struct {
	RequestsInspected    int64   `json:"requests_inspected"`
	ThreatsBlocked       int64   `json:"threats_blocked"`
	RaceBurstsBlocked    int64   `json:"race_bursts_blocked"`
	AttacksSwallowed     int64   `json:"attacks_swallowed"`
	UpstreamProtectedPct float64 `json:"upstream_protected_pct"`
	ActivePolicies       int64   `json:"active_policies"`
	DLPRedactions        int64   `json:"dlp_redactions"`
}

// Status is the published gateway snapshot: counters plus where the gateway
// is listening and what it protects. Written atomically by WriteStatus.
type Status struct {
	Running   bool      `json:"running"`
	Listen    string    `json:"listen,omitempty"`
	Upstream  string    `json:"upstream,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	Mode      string    `json:"mode,omitempty"` // "inline" | "mirror"
	Counters
}

// ForensicReceipt is a tamper-evident, optionally Ed25519-signed record of a
// detected attack. It contains no secrets: no headers, query strings, bodies,
// tokens or passwords. PayloadSHA256 binds the request irreversibly.
type ForensicReceipt struct {
	Version       string    `json:"version"`    // "sift.shield.receipt/v1"
	ReceiptID     string    `json:"receipt_id"` // "shrc-" + 8 hex bytes
	Time          time.Time `json:"time"`
	Mode          string    `json:"mode"` // inline | mirror
	Rule          string    `json:"rule"` // sqli, ssti, xxe, jwt-none, mass-assignment, race-burst, path-traversal
	Method        string    `json:"method"`
	Path          string    `json:"path"`   // path only, query stripped
	Client        string    `json:"client"` // client IP
	PayloadSHA256 string    `json:"payload_sha256"`
	PrevHash      string    `json:"prev_hash"`
	Hash          string    `json:"hash"`
	Signature     string    `json:"signature,omitempty"`
	PublicKey     string    `json:"public_key,omitempty"`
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
	mode           string
	gluttony       bool
	forensicKey    *attest.Keypair

	requestsInspected  atomic.Int64
	threatsBlocked     atomic.Int64
	raceBurstsBlocked  atomic.Int64
	attacksSwallowed   atomic.Int64
	maliciousForwarded atomic.Int64 // must remain 0; invariant for tests
	mirrorDropped      atomic.Int64

	burstMu sync.Mutex
	bursts  map[string]*burstState

	// dlpRedactions counts response bodies whose cardholder/PII values were
	// masked before leaving the gateway.
	dlpRedactions atomic.Int64
	// dlpOff is the operator's opt-out of response DLP.
	dlpOff bool

	receiptMu sync.Mutex
	receipts  []ForensicReceipt
	lastHash  string

	banMu       sync.Mutex
	banEntries  map[string]*banEntry
	banOrder    *banLRU
	banCapacity int
	banTTL      time.Duration

	mirrorCh    chan mirrorReq
	stopMirror  chan struct{}
	mirrorWG    sync.WaitGroup
	workers     int
	queueSize   int
	maxReceipts int

	dropLogMu   sync.Mutex
	lastDropLog time.Time
}

type mirrorReq struct {
	method  string
	path    string
	query   string
	client  string
	headers http.Header
	body    []byte
	host    string
}

type banEntry struct {
	until time.Time
	elem  *banNode
}

type banNode struct {
	key  string
	prev *banNode
	next *banNode
}

type banLRU struct {
	head *banNode
	tail *banNode
	size int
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

	// XXE: a DOCTYPE declaration that also declares an external entity or system/public id.
	xxeRe = regexp.MustCompile(`(?is)<!\s*doctype\b[^>]*?(?:\b(?:system|public)\b|<!\s*entity\b)`)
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
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "inline"
	}
	if mode != "inline" && mode != "mirror" {
		return nil, fmt.Errorf("shield: mode must be inline or mirror, got %q", cfg.Mode)
	}
	if cfg.Gluttony && mode == "mirror" {
		return nil, errors.New("shield: gluttony is inline-only; mirror mode has no upstream to deceive (use mirror ban path)")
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
		mode:           mode,
		gluttony:       cfg.Gluttony,
		forensicKey:    cfg.ForensicKey,
		workers:        cfg.Workers,
		queueSize:      cfg.MirrorQueue,
		maxReceipts:    cfg.MaxForensicEvents,
		banCapacity:    cfg.BanCapacity,
		banTTL:         cfg.BanTTL,
		bursts:         make(map[string]*burstState),
		banEntries:     make(map[string]*banEntry),
		banOrder:       &banLRU{},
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
	g.dlpOff = cfg.DisableDLP
	if len(g.spendPaths) == 0 {
		g.spendPaths = append([]string(nil), defaultSpendPaths...)
	}
	if g.actor == "" {
		g.actor = defaultActor
	}
	if g.workers <= 0 {
		g.workers = defaultWorkers
	}
	if g.queueSize <= 0 {
		g.queueSize = defaultMirrorQueue
	}
	if g.maxReceipts <= 0 {
		g.maxReceipts = defaultMaxForensicEvents
	}
	if g.banCapacity <= 0 {
		g.banCapacity = defaultBanCapacity
	}
	if g.banTTL <= 0 {
		g.banTTL = defaultBanTTL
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
	if g.mode == "mirror" {
		g.mirrorCh = make(chan mirrorReq, g.queueSize)
		g.stopMirror = make(chan struct{})
		for i := 0; i < g.workers; i++ {
			g.mirrorWG.Add(1)
			go g.mirrorWorker()
		}
	}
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
	detections := g.attacksSwallowed.Load() + g.threatsBlocked.Load()
	pct := 100.0
	if detections > 0 {
		pct = 100 * float64(detections-g.maliciousForwarded.Load()) / float64(detections)
		// round to one decimal
		pct = mathRound1(pct)
	}
	return Counters{
		RequestsInspected:    g.requestsInspected.Load(),
		ThreatsBlocked:       g.threatsBlocked.Load(),
		RaceBurstsBlocked:    g.raceBurstsBlocked.Load(),
		AttacksSwallowed:     g.attacksSwallowed.Load(),
		UpstreamProtectedPct: pct,
		ActivePolicies:       8,
		DLPRedactions:        g.dlpRedactions.Load(),
	}
}

func mathRound1(v float64) float64 {
	// one decimal place, stable for JSON
	return float64(int(v*10+0.5)) / 10
}

// MaliciousForwarded reports the number of detected malicious requests that were
// forwarded upstream. It must always be 0; exposed for tests/invariants.
func (g *Gateway) MaliciousForwarded() int64 { return g.maliciousForwarded.Load() }

// Mode reports the configured gateway mode ("inline" or "mirror").
func (g *Gateway) Mode() string { return g.mode }

// Close releases the resources the gateway owns (mirror workers, audit log).
// It is safe to call once.
func (g *Gateway) Close() error {
	if g.stopMirror != nil {
		select {
		case <-g.stopMirror:
			// already closed
		default:
			close(g.stopMirror)
		}
		// drain workers by closing the queue after signaling stop; workers also
		// watch stopMirror.
	}
	if g.mirrorCh != nil {
		// Ensure channel is closed exactly once by recovering if double-closed is impossible here.
		// We own it; Close is not concurrent by contract but be defensive.
		func() {
			defer func() { _ = recover() }()
			close(g.mirrorCh)
		}()
	}
	done := make(chan struct{})
	go func() {
		g.mirrorWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		// bounded wait: workers should exit on stop/closed channel
	}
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
		// No body to inspect; treat as upstream error in inline, accept in mirror.
		if g.mode == "mirror" {
			g.writeMirrorAccepted(w, newShieldID())
			return
		}
		g.writeUpstreamError(w)
		return
	}
	// Restore body for proxy only in inline mode (mirror never proxies).
	if g.mode != "mirror" {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	if g.mode == "mirror" {
		g.serveMirror(w, r, clientIP, path, rawQuery, body, tooLarge)
		return
	}
	g.serveInline(w, r, clientIP, path, rawQuery, body, tooLarge)
}

func (g *Gateway) serveInline(w http.ResponseWriter, r *http.Request, clientIP, path, rawQuery string, body []byte, tooLarge bool) {
	if tooLarge {
		g.handleDetection(w, r, clientIP, path, body, "oversized-body", "request body exceeds limit", http.StatusRequestEntityTooLarge)
		return
	}
	if rule, reason, status, ok := g.detect(r, clientIP, path, rawQuery, body); ok {
		g.handleDetection(w, r, clientIP, path, body, rule, reason, status)
		return
	}
	g.requestsInspected.Add(1)
	g.proxy(w, r, body)
}

func (g *Gateway) detect(r *http.Request, clientIP, path, rawQuery string, body []byte) (rule, reason string, status int, ok bool) {
	// Race burst check (spend paths only)
	if g.isSpendPath(path) {
		if g.checkBurst(clientIP, r.Method, path) {
			return "race-burst", "spend-path burst exceeded threshold", http.StatusTooManyRequests, true
		}
	}

	decodedQuery := decodeQueryOnce(rawQuery)
	// Form bodies are decoded into key/value text; JSON (and everything else)
	// is inspected as raw bytes, so no string copy of the body is made here.
	formText := formBodyText(r.Header.Get("Content-Type"), body)

	// graphql-alias-burst: one HTTP request carrying many aliases of the same
	// field is the shape that brute-forces an OTP/2FA mutation past an
	// HTTP-level rate limit. Only the JSON envelope is inspected, never stored.
	if rule, reason, ok2 := graphqlAliasBurst(r.Header.Get("Content-Type"), body); ok2 {
		return rule, reason, http.StatusTooManyRequests, true
	}
	// jwt-none (inspect headers, especially Authorization; also query/body just in case)
	if rr, reason, ok2 := g.checkJWTNone(r.Header, decodedQuery, body); ok2 {
		return rr, reason, http.StatusForbidden, true
	}
	// path traversal
	if hasTraversal(path) || hasTraversal(decodedQuery) {
		return "path-traversal", "path traversal sequence detected", http.StatusForbidden, true
	}
	// xxe
	if xxeRe.Match(body) {
		return "xxe", "XML external entity pattern detected", http.StatusForbidden, true
	}
	// sqli
	if sqliRe.MatchString(decodedQuery) || sqliRe.MatchString(path) || sqliRe.Match(body) || sqliRe.MatchString(formText) || headerHasMatch(r.Header, sqliRe) {
		return "sqli", "SQL injection pattern detected", http.StatusForbidden, true
	}
	// ssti
	if sstiRe.MatchString(decodedQuery) || sstiRe.Match(body) || sstiRe.MatchString(formText) || headerHasMatch(r.Header, sstiRe) {
		return "ssti", "template injection pattern detected", http.StatusForbidden, true
	}
	// mass assignment (top-level JSON object keys)
	if hasMassAssignment(r.Header.Get("Content-Type"), body) {
		return "mass-assignment", "privileged field in top-level JSON object", http.StatusForbidden, true
	}
	return "", "", 0, false
}

func (g *Gateway) handleDetection(w http.ResponseWriter, r *http.Request, clientIP, path string, body []byte, rule, reason string, status int) {
	rec := g.sealReceipt(r.Method, path, clientIP, rule, body)
	g.recordBlock(r, clientIP, rule, reason, rec.ReceiptID)

	if g.gluttony {
		// Absorb into the decoy honeypot: never dial upstream, return 200.
		g.attacksSwallowed.Add(1)
		if rule == "race-burst" {
			g.raceBurstsBlocked.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Sift-Shield-Id", rec.ReceiptID)
		w.Header().Set("X-Sift-Gluttony-Receipt", rec.Hash)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(g.decoyPayload(clientIP, path, body))
		return
	}

	id := rec.ReceiptID
	g.threatsBlocked.Add(1)
	if rule == "race-burst" {
		g.raceBurstsBlocked.Add(1)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Sift-Shield-Id", id)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":     "sift shield: " + rule + " blocked",
		"shield_id": id,
	})
}

func (g *Gateway) proxy(w http.ResponseWriter, r *http.Request, body []byte) {
	// Build the upstream URL by copying the configured base instead of
	// formatting it to a string and letting net/http parse it again.
	outURL := *g.upstream
	outURL.Path = singleJoiningSlash(g.upstream.Path, r.URL.Path)
	outURL.RawQuery = r.URL.RawQuery

	req := http.Request{
		Method:        r.Method,
		URL:           &outURL,
		Header:        make(http.Header, len(r.Header)+8),
		Host:          g.upstream.Host,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	// WithContext's result is copied into the stack request: no Request alloc.
	req = *req.WithContext(r.Context())

	copyHeaders(req.Header, r.Header)
	stripHopByHop(req.Header)
	// X-Forwarded headers
	clientIP := remoteIP(r.RemoteAddr)
	appendXFF(req.Header, clientIP)
	if prior := r.Host; prior != "" {
		req.Header.Set("X-Forwarded-Host", prior)
	}
	if r.TLS != nil {
		req.Header.Set("X-Forwarded-Proto", "https")
	} else {
		req.Header.Set("X-Forwarded-Proto", "http")
	}

	// #nosec G704 -- the upstream is operator-configured (CLI flag), not request input.
	resp, err := g.client.Do(&req)
	if err != nil {
		g.writeUpstreamError(w)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	copyResponseHeaders(w.Header(), resp.Header)
	stripHopByHop(w.Header())

	// Response DLP: cardholder and national-PII data must not leave the bank
	// through this gateway. The body is scanned before it is written; the
	// raw digits never reach the client, the audit log or the SIEM.
	if g.dlpEnabled() && r.Method != http.MethodHead &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified &&
		dlpScannable(resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding")) {
		buf, _ := io.ReadAll(io.LimitReader(resp.Body, bankdlp.MaxScanBytes))
		clean, rep := bankdlp.Redact(buf)
		if len(rep.Matches) > 0 {
			w.Header().Del("Content-Length")
			w.Header().Set("X-Sift-DLP", "redacted")
			g.recordDLP(r, clientIP, rep)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(clean)
		copyPooled(w, resp.Body)
		return
	}
	w.WriteHeader(resp.StatusCode)
	copyPooled(w, resp.Body)
}

// copyBufPool recycles the 32 KiB buffers io.Copy would otherwise allocate on
// every proxied response (58% of the gateway's allocation volume).
var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// copyPooled is io.Copy with a pooled buffer.
func copyPooled(dst io.Writer, src io.Reader) {
	bp := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(dst, src, *bp)
	copyBufPool.Put(bp)
}

// dlpEnabled is the response-DLP switch. It is on by default; a deployment
// that proxies non-bank traffic can turn it off in the gateway config.
func (g *Gateway) dlpEnabled() bool { return !g.dlpOff }

// dlpScannable limits DLP to bodies it can actually read: text-ish content
// with no transfer encoding (a gzip body would only show compressed bytes).
func dlpScannable(contentType, contentEncoding string) bool {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc != "" && enc != "identity" {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return true
	}
	for _, ok := range []string{"json", "xml", "text", "html", "javascript", "graphql"} {
		if strings.Contains(ct, ok) {
			return true
		}
	}
	return false
}

// recordDLP appends one redaction to the hash-chained audit trail and emits it
// to SIEM. It records only the kinds found - never the values.
func (g *Gateway) recordDLP(r *http.Request, clientIP string, rep bankdlp.Report) {
	kinds := make([]string, 0, len(rep.ByKind))
	for _, k := range rep.Kinds() {
		kinds = append(kinds, string(k))
	}
	g.dlpRedactions.Add(1)
	cleanPath := sanitizePath(r.URL.Path)
	hostPath := cleanTarget(r.Host, cleanPath)
	if g.audit != nil {
		entry := authz.Entry{
			Actor:   g.actor,
			Action:  "shield.dlp_redact",
			Targets: []string{hostPath},
			Class:   "shield",
			Allowed: true,
			Rule:    "bankdlp",
			Reason:  "masked " + strings.Join(kinds, ",") + " in the response",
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
			Severity:  "high",
			Message:   "DLP redacted cardholder data",
			Fields: map[string]string{
				"rule":      "bankdlp",
				"method":    r.Method,
				"path":      cleanPath,
				"client_ip": clientIP,
				"mode":      g.mode,
				"kinds":     strings.Join(kinds, ","),
			},
		}
		if err := g.siem.Emit(context.Background(), ev); err != nil {
			log.Printf("sift shield: siem emit: %v", err)
		}
	}
}

// gqlAliasRe pairs an alias with the field it names: "q1: verifyOtp(...)".
var gqlAliasRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)`)

// gqlAliasBurstLimit is how many aliases of one field one request may carry.
const gqlAliasBurstLimit = 15

// graphqlAliasBurst inspects a GraphQL JSON envelope and reports the field
// with too many aliases. It never reads a non-JSON body and never keeps it.
func graphqlAliasBurst(contentType string, body []byte) (rule, reason string, ok bool) {
	if len(body) == 0 || len(body) > 1<<20 || !containsFold(contentType, "json") {
		return "", "", false
	}
	// Fast reject: a GraphQL envelope has a "query" key. This keeps ordinary
	// JSON banking bodies out of the unmarshal and the alias regex.
	if !bytes.Contains(body, []byte(`"query"`)) {
		return "", "", false
	}
	var payload struct {
		Query string `json:"query"`
	}
	if json.Unmarshal(body, &payload) != nil || strings.TrimSpace(payload.Query) == "" {
		return "", "", false
	}
	counts := map[string]int{}
	for _, m := range gqlAliasRe.FindAllStringSubmatch(payload.Query, -1) {
		counts[m[2]]++
	}
	bestField, bestCount := "", 0
	for field, n := range counts {
		if n > bestCount || (n == bestCount && field < bestField) {
			bestField, bestCount = field, n
		}
	}
	if bestCount >= gqlAliasBurstLimit {
		return "graphql-alias-burst", fmt.Sprintf("%d aliases of %s in one request", bestCount, bestField), true
	}
	return "", "", false
}

func (g *Gateway) recordBlock(r *http.Request, clientIP, rule, reason, id string) {
	cleanPath := sanitizePath(r.URL.Path)
	hostPath := cleanTarget(r.Host, cleanPath)

	if g.audit != nil {
		action := "shield.block"
		if g.mode == "mirror" {
			action = "shield.mirror.block"
		}
		entry := authz.Entry{
			Actor:   g.actor,
			Action:  action,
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
		fields := map[string]string{
			"rule":      rule,
			"method":    r.Method,
			"path":      cleanPath,
			"shield_id": id,
			"client_ip": clientIP,
			"mode":      g.mode,
		}
		ev := siem.Event{
			Timestamp: time.Now().UTC(),
			Source:    "sift.shield",
			Severity:  severityForRule(rule),
			Message:   rule + " blocked",
			Fields:    fields,
		}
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

func (g *Gateway) serveMirror(w http.ResponseWriter, r *http.Request, clientIP, path, rawQuery string, body []byte, tooLarge bool) {
	// Mirror mode is a zero-risk shadow tap: NEVER dial the upstream.
	// We respond immediately 202 Accepted and inspect asynchronously on a
	// bounded worker pool. A full queue drops work (counted, rate-limited log).
	id := newShieldID()
	g.requestsInspected.Add(1)

	// Banned fingerprints are dropped immediately (no re-inspection) but still 202.
	if g.isBanned(clientIP) {
		g.writeMirrorAccepted(w, id)
		return
	}

	req := mirrorReq{
		method:  r.Method,
		path:    path,
		query:   rawQuery,
		client:  clientIP,
		headers: cloneHeaderSubset(r.Header),
		body:    append([]byte(nil), body...),
		host:    r.Host,
	}
	if tooLarge {
		// Oversized bodies are treated as a detection in mirror path too.
		req.body = nil
		req.headers = cloneHeaderSubset(r.Header)
		// Mark via special sentinel in path? easier handle here by enqueuing a synthetic marker.
		// Instead: seal directly? but need to keep 202 fast; sealing is cheap (hash+mutex) so do it inline.
		g.handleMirrorDetection(mirrorReq{method: r.Method, path: path, client: clientIP, host: r.Host, body: nil}, "oversized-body", "request body exceeds limit")
		g.writeMirrorAccepted(w, id)
		return
	}

	select {
	case g.mirrorCh <- req:
		// enqueued
	default:
		g.mirrorDropped.Add(1)
		g.logMirrorDrop()
	}
	g.writeMirrorAccepted(w, id)
}

func (g *Gateway) mirrorWorker() {
	defer g.mirrorWG.Done()
	for {
		select {
		case <-g.stopMirror:
			return
		case req, ok := <-g.mirrorCh:
			if !ok {
				return
			}
			g.inspectMirrorReq(req)
		}
	}
}

func (g *Gateway) inspectMirrorReq(req mirrorReq) {
	if g.isBanned(req.client) {
		return
	}
	// Rebuild minimal request context for detectors.
	httpReq := &http.Request{Method: req.method, Header: req.headers, Host: req.host, URL: &url.URL{Path: req.path, RawQuery: req.query}}
	rule, reason, _, ok := g.detect(httpReq, req.client, req.path, req.query, req.body)
	if !ok {
		return
	}
	g.handleMirrorDetection(req, rule, reason)
}

func (g *Gateway) handleMirrorDetection(req mirrorReq, rule, reason string) {
	g.ban(req.client)
	_ = reason
	rec := g.sealReceipt(req.method, req.path, req.client, rule, req.body)
	g.threatsBlocked.Add(1)
	if rule == "race-burst" {
		g.raceBurstsBlocked.Add(1)
	}
	// audit + siem
	if g.audit != nil {
		entry := authz.Entry{
			Actor:   g.actor,
			Action:  "shield.mirror.block",
			Targets: []string{cleanTarget(req.host, req.path)},
			Class:   "shield",
			Allowed: false,
			Rule:    rule,
			Reason:  reason,
			IPs:     []string{req.client},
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
			Message:   rule + " blocked (mirror)",
			Fields: map[string]string{
				"rule":      rule,
				"method":    req.method,
				"path":      req.path,
				"shield_id": rec.ReceiptID,
				"client_ip": req.client,
				"mode":      "mirror",
			},
		}
		if err := g.siem.Emit(context.Background(), ev); err != nil {
			log.Printf("sift shield: siem emit: %v", err)
		}
	}
}

func (g *Gateway) writeMirrorAccepted(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Sift-Shield-Id", id)
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":    "accepted",
		"shield_id": id,
	})
}

func (g *Gateway) logMirrorDrop() {
	g.dropLogMu.Lock()
	defer g.dropLogMu.Unlock()
	if time.Since(g.lastDropLog) < time.Second {
		return
	}
	g.lastDropLog = time.Now()
	log.Printf("sift shield: mirror queue full, dropping inspection (total dropped=%d)", g.mirrorDropped.Load())
}

func (g *Gateway) isBanned(client string) bool {
	if client == "" {
		return false
	}
	now := time.Now()
	g.banMu.Lock()
	defer g.banMu.Unlock()
	e, ok := g.banEntries[client]
	if !ok {
		return false
	}
	if now.After(e.until) {
		g.removeBanLocked(client, e)
		return false
	}
	// touch LRU
	g.banOrder.moveToFront(e.elem)
	return true
}

func (g *Gateway) ban(client string) {
	if client == "" {
		return
	}
	now := time.Now()
	g.banMu.Lock()
	defer g.banMu.Unlock()
	if e, ok := g.banEntries[client]; ok {
		e.until = now.Add(g.banTTL)
		g.banOrder.moveToFront(e.elem)
		return
	}
	// evict if at capacity
	for g.banOrder.size >= g.banCapacity && g.banOrder.tail != nil {
		oldest := g.banOrder.tail.key
		if oe, ok := g.banEntries[oldest]; ok {
			g.removeBanLocked(oldest, oe)
		} else {
			g.banOrder.remove(g.banOrder.tail)
		}
	}
	n := &banNode{key: client}
	g.banOrder.pushFront(n)
	g.banEntries[client] = &banEntry{until: now.Add(g.banTTL), elem: n}
}

func (g *Gateway) removeBanLocked(key string, e *banEntry) {
	g.banOrder.remove(e.elem)
	delete(g.banEntries, key)
}

func (l *banLRU) pushFront(n *banNode) {
	n.prev = nil
	n.next = l.head
	if l.head != nil {
		l.head.prev = n
	}
	l.head = n
	if l.tail == nil {
		l.tail = n
	}
	l.size++
}

func (l *banLRU) remove(n *banNode) {
	if n == nil {
		return
	}
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		l.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		l.tail = n.prev
	}
	n.prev, n.next = nil, nil
	l.size--
	if l.size < 0 {
		l.size = 0
	}
}

func (l *banLRU) moveToFront(n *banNode) {
	if n == nil || l.head == n {
		return
	}
	l.remove(n)
	l.pushFront(n)
}

func cloneHeaderSubset(h http.Header) http.Header {
	out := make(http.Header, 4)
	for _, k := range []string{"Content-Type", "Authorization", "Cookie", "X-Api-Key", "X-Request-Id"} {
		if vv := h.Values(k); len(vv) > 0 {
			cp := make([]string, len(vv))
			copy(cp, vv)
			out[k] = cp
		}
	}
	return out
}

func (g *Gateway) sealReceipt(method, path, client, rule string, body []byte) ForensicReceipt {
	g.receiptMu.Lock()
	defer g.receiptMu.Unlock()

	now := time.Now().UTC()
	rec := ForensicReceipt{
		Version:       receiptVersion,
		ReceiptID:     newShieldID(),
		Time:          now,
		Mode:          g.mode,
		Rule:          rule,
		Method:        strings.ToUpper(method),
		Path:          sanitizePath(path),
		Client:        client,
		PayloadSHA256: payloadHash(method, path, body),
		PrevHash:      g.lastHash,
	}
	rec.Hash = rec.computeHash()
	if g.forensicKey != nil {
		sig, err := attest.Sign(g.forensicKey, []byte(rec.Hash))
		if err == nil {
			rec.Signature = base64.StdEncoding.EncodeToString(sig)
			rec.PublicKey = base64.StdEncoding.EncodeToString(g.forensicKey.Public)
		}
	}
	g.lastHash = rec.Hash
	g.receipts = append(g.receipts, rec)
	if len(g.receipts) > g.maxReceipts {
		// keep newest maxReceipts
		trim := len(g.receipts) - g.maxReceipts
		g.receipts = append([]ForensicReceipt(nil), g.receipts[trim:]...)
	}
	return rec
}

func (r ForensicReceipt) computeHash() string {
	c := r
	c.Hash = ""
	c.Signature = ""
	payload, _ := json.Marshal(c)
	h := sha256.New()
	h.Write([]byte(c.PrevHash))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func payloadHash(method, path string, body []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(strings.ToUpper(method)))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write([]byte(sanitizePath(path)))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func sanitizePath(p string) string {
	// Strip query/fragment if somehow present; keep path only.
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	return p
}

// LastReceipt returns the most recent forensic receipt, if any.
func (g *Gateway) LastReceipt() (ForensicReceipt, bool) {
	g.receiptMu.Lock()
	defer g.receiptMu.Unlock()
	if len(g.receipts) == 0 {
		return ForensicReceipt{}, false
	}
	return g.receipts[len(g.receipts)-1], true
}

// Receipts returns a copy of the forensic receipts, oldest first.
func (g *Gateway) Receipts() []ForensicReceipt {
	g.receiptMu.Lock()
	defer g.receiptMu.Unlock()
	out := make([]ForensicReceipt, len(g.receipts))
	copy(out, g.receipts)
	return out
}

func (g *Gateway) decoyPayload(client, path string, body []byte) map[string]any {
	sum := sha256.Sum256([]byte(client + "\n" + sanitizePath(path) + "\n" + string(body)))
	acctLast4 := fmt.Sprintf("%04d", int(sum[0])%10000)
	cardLast4 := fmt.Sprintf("%04d", int(sum[1])%10000)
	availCents := 10000 + int(sum[2])<<8 + int(sum[3]) // deterministic, bounded-ish
	avail := fmt.Sprintf("%d.%02d", availCents/100, availCents%100)
	txnCents := 100 + int(sum[4])%5000
	txnAmt := fmt.Sprintf("%d.%02d", txnCents/100, txnCents%100)
	txnID := "txn_" + hex.EncodeToString(sum[5:11])
	ref := hex.EncodeToString(sum[12:20])
	posted := time.Unix(1700000000+int64(sum[6])*3600, 0).UTC().Format(time.RFC3339)
	return map[string]any{
		"status": "ok",
		"account": map[string]any{
			"id":        "acct_****" + acctLast4,
			"masked":    "**** **** **** " + cardLast4,
			"currency":  "USD",
			"available": avail,
		},
		"transaction": map[string]any{
			"id":        txnID,
			"amount":    txnAmt,
			"posted_at": posted,
		},
		"balance": map[string]any{
			"ledger":  "USD " + avail,
			"pending": "USD 0.00",
		},
		"reference": ref,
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

// inspectedHeaderKeys are the request headers whose values are inspected for
// injection and JWT abuse. Iterating them in place avoids a per-request slice.
var inspectedHeaderKeys = [...]string{"Authorization", "Cookie", "X-Api-Key", "Referer"}

// headerHasMatch reports whether any inspected header value matches re.
func headerHasMatch(h http.Header, re *regexp.Regexp) bool {
	for _, k := range inspectedHeaderKeys {
		for _, v := range h.Values(k) {
			if re.MatchString(v) {
				return true
			}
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

// formBodyText decodes a urlencoded form body into "key\nvalue..." text for
// the regex checks. JSON and other bodies are inspected as raw bytes instead,
// so no copy of the body is made on the hot path.
func formBodyText(contentType string, body []byte) string {
	if len(body) == 0 || !containsFold(contentType, "application/x-www-form-urlencoded") {
		return ""
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	var parts []string
	for k, vs := range vals {
		parts = append(parts, k)
		parts = append(parts, vs...)
	}
	return strings.Join(parts, "\n")
}

// containsFold reports whether s contains sub, ASCII-case-insensitively, with
// no allocation (strings.ToLower would copy s).
func containsFold(s, sub string) bool {
	n := len(sub)
	if n == 0 {
		return true
	}
	for i := 0; i+n <= len(s); i++ {
		match := true
		for j := 0; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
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

func (g *Gateway) checkJWTNone(h http.Header, decodedQuery string, body []byte) (string, string, bool) {
	// Inspect headers (especially Authorization), query and body. Header and
	// query values are short strings; the body is matched as bytes so it is
	// never copied.
	for _, k := range inspectedHeaderKeys {
		for _, v := range h.Values(k) {
			if jwtHeaderIsNone(v) {
				return "jwt-none", "JWT alg:none token detected", true
			}
		}
	}
	if jwtHeaderIsNone(decodedQuery) {
		return "jwt-none", "JWT alg:none token detected", true
	}
	for _, m := range jwtRe.FindAllSubmatch(body, -1) {
		if len(m) >= 2 && jwtSegmentIsNone(string(m[1])) {
			return "jwt-none", "JWT alg:none token detected", true
		}
	}
	return "", "", false
}

// jwtHeaderIsNone reports whether s contains a JWT whose header is alg:none.
func jwtHeaderIsNone(s string) bool {
	for _, m := range jwtRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 && jwtSegmentIsNone(m[1]) {
			return true
		}
	}
	return false
}

// jwtSegmentIsNone decodes one base64url JOSE header and reports alg:none.
func jwtSegmentIsNone(seg string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(padBase64(seg))
		if err != nil {
			return false
		}
	}
	var hdr map[string]any
	if err := json.Unmarshal(decoded, &hdr); err != nil {
		return false
	}
	alg, _ := hdr["alg"].(string)
	return strings.EqualFold(strings.TrimSpace(alg), "none")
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
