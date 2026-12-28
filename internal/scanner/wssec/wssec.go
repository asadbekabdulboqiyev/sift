package wssec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	defaultOrigin    = "https://evil.example"
	defaultTimeout   = 5 * time.Second
	defaultMaxFrames = 64
	defaultMaxBurst  = 32
	maxReadBytes     = 1 << 20 // 1 MiB
	maxEvidenceBytes = 120
	wsGUID           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// Config bounds one WebSocket security scan.
type Config struct {
	TargetURL string        // ws://, wss://, or http(s):// (mapped); required
	Origin    string        // forged Origin to test (default https://evil.example)
	Headers   http.Header   // extra handshake headers (Authorization etc.); never logged
	Timeout   time.Duration // per-dial/read deadline (default 5s)
	MaxFrames int           // bound on frames read per phase (default 64)
	MaxBurst  int           // frames sent in the rate-limit probe (default 32)
	Client    *http.Client  // optional dial client (tests); nil builds one

	// internal
	wsKey string
}

// Finding is one WebSocket security weakness (evidence is redacted).
type Finding struct {
	ID       string `json:"id"`       // stable slug, e.g. "cswsh-origin-accepted"
	Severity string `json:"severity"` // critical, high, medium, low, info
	Title    string `json:"title"`
	Evidence string `json:"evidence"` // redacted: never a token, cookie or raw credential
	CWE      string `json:"cwe,omitempty"`
}

// Report is the result of one scan.
type Report struct {
	Target    string    `json:"target"`
	Reachable bool      `json:"reachable"`
	Checks    int       `json:"checks"`
	Findings  []Finding `json:"findings"`
	Notes     []string  `json:"notes,omitempty"`
}

// Scan runs the bounded, read-only WebSocket security probes against cfg.TargetURL.
func Scan(ctx context.Context, cfg Config) (Report, error) {
	if ctx == nil {
		return Report{}, errors.New("wssec: nil context")
	}
	cfg = withDefaults(cfg)
	target, err := normalizeTarget(cfg.TargetURL)
	if err != nil {
		return Report{Target: strings.TrimSpace(cfg.TargetURL)}, err
	}

	conn, respStatus, respHeaders, usedKey, err := dialAndHandshake(ctx, cfg, target)
	if err != nil {
		return Report{Target: target.String(), Findings: []Finding{}}, err
	}
	defer func() { _ = conn.Close() }()
	cfg.wsKey = usedKey

	report := Report{Target: target.String(), Findings: []Finding{}}

	// Non-101 is not reachable for frame probes.
	if respStatus != http.StatusSwitchingProtocols {
		if respStatus == http.StatusUnauthorized || respStatus == http.StatusForbidden || respStatus == http.StatusNotFound {
			report.Findings = append(report.Findings, Finding{
				ID:       "handshake-refused",
				Severity: "info",
				Title:    "WebSocket handshake refused",
				Evidence: fmt.Sprintf("status=%d origin=%s", respStatus, redactText(cfg.Origin, cfg)),
			})
		}
		return report, nil
	}

	// Validate Accept header
	accept := respHeaders.Get("Sec-Websocket-Accept")
	if accept == "" {
		accept = respHeaders.Get("Sec-WebSocket-Accept")
	}
	if !validAccept(cfg.wsKey, accept) {
		return Report{Target: target.String(), Findings: []Finding{}}, fmt.Errorf("wssec: bad Sec-WebSocket-Accept")
	}

	report.Reachable = true
	report.Checks++

	ws := newWSConn(conn, cfg.MaxFrames)
	// set deadline for probes
	_ = conn.SetDeadline(deadlineFromContext(ctx, cfg.Timeout))

	// 1) Unauth/privileged frame probes. The observations feed the CSWSH
	// classification below: a cross-origin handshake that only serves a
	// public market-data feed is a broadcast, not data leakage.
	report.Checks++
	var obs observedData
	{
		findings, o := probeFrameAccess(ctx, ws, cfg)
		report.Findings = append(report.Findings, findings...)
		obs.merge(o)
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	// CSWSH classification. Without auth headers the forged Origin was
	// accepted outright; with them it was accepted but the token is still
	// required. Public-only data downgrades it to a note.
	authSupplied := hasAuthHeaders(cfg.Headers)
	switch {
	case obs.public && !obs.sensitive:
		report.Notes = append(report.Notes, fmt.Sprintf("cross-origin WebSocket handshake accepted but only public market-data frames were served (benign public feed, not CSWSH data leakage); origin=%s", redactText(cfg.Origin, cfg)))
	case !authSupplied:
		report.Findings = append(report.Findings, Finding{
			ID:       "cswsh-origin-accepted",
			Severity: "high",
			Title:    "Cross-origin WebSocket handshake accepted without authentication",
			Evidence: fmt.Sprintf("forged Origin accepted (status=101) with no caller auth headers; origin=%s", redactText(cfg.Origin, cfg)),
			CWE:      "CWE-346",
		})
	default:
		report.Findings = append(report.Findings, Finding{
			ID:       "cswsh-origin-accepted-auth",
			Severity: "medium",
			Title:    "Cross-origin WebSocket handshake accepted; origin not enforced (token still required)",
			Evidence: fmt.Sprintf("forged Origin accepted (status=101) while auth headers were supplied; origin=%s", redactText(cfg.Origin, cfg)),
			CWE:      "CWE-346",
		})
	}

	// 2) Injection probes.
	report.Checks++
	report.Findings = append(report.Findings, probeInjection(ctx, ws, cfg)...)
	if err := ctx.Err(); err != nil {
		return report, err
	}

	// 3) Burst/rate-limit.
	report.Checks++
	report.Findings = append(report.Findings, probeBurst(ctx, ws, cfg))

	_ = ws.writeClose(1000)
	if err := ctx.Err(); err != nil {
		return report, err
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].ID == report.Findings[j].ID {
			return report.Findings[i].Severity < report.Findings[j].Severity
		}
		return report.Findings[i].ID < report.Findings[j].ID
	})
	return report, nil
}

func withDefaults(cfg Config) Config {
	if strings.TrimSpace(cfg.Origin) == "" {
		cfg.Origin = defaultOrigin
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxFrames <= 0 {
		cfg.MaxFrames = defaultMaxFrames
	}
	if cfg.MaxBurst <= 0 {
		cfg.MaxBurst = defaultMaxBurst
	}
	if cfg.Headers == nil {
		cfg.Headers = http.Header{}
	}
	return cfg
}

func normalizeTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("wssec: TargetURL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("wssec: parse target: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss", "http", "https":
	default:
		return nil, fmt.Errorf("wssec: unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("wssec: target host is empty")
	}
	// map http(s) -> ws(s) for dialing; keep as is also acceptable but we normalize.
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func hasAuthHeaders(h http.Header) bool {
	if h == nil {
		return false
	}
	for k, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "cookie" || lk == "proxy-authorization" {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
		// also treat bearer/api-key custom headers as auth
		if strings.Contains(lk, "token") || strings.Contains(lk, "api-key") || strings.Contains(lk, "apikey") {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	return false
}
