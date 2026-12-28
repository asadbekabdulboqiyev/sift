package wssec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// dataClass is what a WebSocket frame response reveals.
type dataClass int

const (
	dataNone      dataClass = iota // ack, error or empty
	dataPublic                     // public market data (FX ticker, rates)
	dataSensitive                  // account, balance, role, PII
)

// observedData accumulates the classes seen across frame probes. CSWSH is only
// data leakage when something sensitive was served: a public FX ticker that
// any browser may read is a benign broadcast, not a vulnerability.
type observedData struct {
	sensitive bool
	public    bool
}

func (o *observedData) add(c dataClass) {
	switch c {
	case dataSensitive:
		o.sensitive = true
	case dataPublic:
		o.public = true
	}
}

func (o *observedData) merge(other observedData) {
	o.sensitive = o.sensitive || other.sensitive
	o.public = o.public || other.public
}

// sensitiveDataKeys are response keys that mean protected banking data.
var sensitiveDataKeys = map[string]struct{}{
	"account": {}, "accounts": {}, "account_id": {}, "balance": {}, "iban": {},
	"pan": {}, "card": {}, "card_number": {}, "admin": {}, "role": {}, "roles": {},
	"is_admin": {}, "permissions": {}, "token": {}, "secret": {}, "email": {},
	"phone": {}, "pinfl": {}, "passport": {}, "otp": {}, "transactions": {},
	"holder": {}, "customer": {}, "customer_id": {}, "owner": {},
}

// publicDataKeys are response keys of a public market-data feed.
var publicDataKeys = map[string]struct{}{
	"symbol": {}, "pair": {}, "price": {}, "rate": {}, "bid": {}, "ask": {},
	"high": {}, "low": {}, "open": {}, "close": {}, "volume": {}, "change": {},
	"ticker": {}, "quote": {}, "base": {}, "quote_currency": {}, "currency": {},
	"timestamp": {}, "ts": {}, "time": {},
}

// classifyData sorts one frame payload into none/public/sensitive. Errors and
// acks are none; protected banking fields are sensitive; a market-data feed
// with no protected field is public.
func classifyData(payload []byte) dataClass {
	trim := strings.TrimSpace(string(payload))
	if trim == "" {
		return dataNone
	}
	var obj map[string]any
	if err := json.Unmarshal(payload, &obj); err == nil {
		if isErrorObject(obj) {
			return dataNone
		}
		cls := dataNone
		for k, v := range obj {
			kn := strings.ToLower(strings.TrimSpace(k))
			if _, ok := sensitiveDataKeys[kn]; ok {
				return dataSensitive
			}
			if _, ok := publicDataKeys[kn]; ok && cls == dataNone {
				cls = dataPublic
			}
			switch classifyValue(v) {
			case dataSensitive:
				return dataSensitive
			case dataPublic:
				if cls == dataNone {
					cls = dataPublic
				}
			}
		}
		return cls
	}
	low := strings.ToLower(trim)
	for _, bad := range []string{"error", "unauthor", "forbidden", "denied", "invalid", "bad request"} {
		if strings.Contains(low, bad) {
			return dataNone
		}
	}
	for _, s := range []string{"balance", "account", "admin", "role", "iban", "pinfl", "card", "passport", "token"} {
		if strings.Contains(low, s) {
			return dataSensitive
		}
	}
	for _, s := range []string{"rate", "price", "ticker", "quote", "symbol"} {
		if strings.Contains(low, s) {
			return dataPublic
		}
	}
	return dataNone
}

// classifyValue classifies nested JSON values by their keys.
func classifyValue(v any) dataClass {
	switch t := v.(type) {
	case map[string]any:
		raw, err := json.Marshal(t)
		if err != nil {
			return dataNone
		}
		return classifyData(raw)
	case []any:
		cls := dataNone
		for _, item := range t {
			switch classifyValue(item) {
			case dataSensitive:
				return dataSensitive
			case dataPublic:
				cls = dataPublic
			}
		}
		return cls
	}
	return dataNone
}

// isErrorObject reports whether a JSON object is an error/denial envelope.
func isErrorObject(obj map[string]any) bool {
	if e, ok := obj["error"]; ok {
		switch v := e.(type) {
		case bool:
			if v {
				return true
			}
		case string:
			if strings.TrimSpace(v) != "" {
				return true
			}
		case nil:
		default:
			return true
		}
	}
	if st, ok := obj["status"].(string); ok {
		switch strings.ToLower(st) {
		case "error", "denied", "unauthorized", "forbidden", "failed":
			return true
		}
	}
	if msg, ok := obj["message"].(string); ok {
		m := strings.ToLower(msg)
		if strings.Contains(m, "unauthor") || strings.Contains(m, "forbidden") || strings.Contains(m, "denied") {
			return true
		}
	}
	return false
}

// indicatesAdmin reports whether a response grants an administrative role.
func indicatesAdmin(payload []byte) bool {
	var v any
	if err := json.Unmarshal(payload, &v); err != nil {
		low := strings.ToLower(string(payload))
		return strings.Contains(low, `"role":"admin"`) || strings.Contains(low, `"is_admin":true`)
	}
	return adminValue(v)
}

func adminValue(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			switch strings.ToLower(k) {
			case "role", "roles", "scope", "is_admin", "isadmin", "admin", "privileged", "permissions":
				if adminishValue(val) {
					return true
				}
			}
			if adminValue(val) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if adminValue(item) {
				return true
			}
		}
	}
	return false
}

func adminishValue(v any) bool {
	switch t := v.(type) {
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "admin" || s == "administrator" || s == "superuser" || s == "root" || s == "all" || s == "*" || strings.Contains(s, "admin")
	case bool:
		return t
	case []any:
		for _, item := range t {
			if adminishValue(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range t {
			if adminishValue(item) {
				return true
			}
		}
	}
	return false
}

func probeFrameAccess(ctx context.Context, ws *wsConn, cfg Config) ([]Finding, observedData) {
	var findings []Finding
	var obs observedData
	payloads := []string{
		`{"action":"subscribe","account":"balance"}`,
		`{"action":"subscribe","account":"admin"}`,
		`{"action":"subscribe","channel":"payments"}`,
		`{"action":"subscribe","account":"balance","role":"admin"}`,
	}
	for i, p := range payloads {
		if ctx.Err() != nil {
			return findings, obs
		}
		if i >= cfg.MaxFrames {
			break
		}
		if err := ws.writeText(p); err != nil {
			return findings, obs
		}
		op, resp, err := ws.readMessage(minDuration(cfg.Timeout, 750*time.Millisecond))
		if err != nil {
			// timeout/no response/close -> no evidence of access
			if isTimeout(err) || errorsIsEOF(err) {
				continue
			}
			// protocol error: we closed, stop probing
			return findings, obs
		}
		if op != opText && op != opBinary {
			continue
		}
		cls := classifyData(resp)
		obs.add(cls)
		// Only protected data counts. A public ticker served on any
		// subscription is a broadcast, not an authorization failure.
		if cls != dataSensitive {
			continue
		}
		ev := evidenceFromResponse(resp, cfg)
		findings = appendIfMissing(findings, Finding{
			ID:       "unauth-frame-access",
			Severity: "high",
			Title:    "WebSocket frame accepted without proper authorization",
			Evidence: "server returned protected data for privileged subscription/action: " + ev,
			CWE:      "CWE-284",
		})
		// Privilege escalation needs the response itself to grant an admin
		// role - the payload merely naming "admin" is not evidence.
		if indicatesAdmin(resp) {
			findings = appendIfMissing(findings, Finding{
				ID:       "privilege-escalation-frame",
				Severity: "medium",
				Title:    "WebSocket privileged frame accepted (possible role escalation)",
				Evidence: "privileged/admin frame returned an administrative role: " + ev,
				CWE:      "CWE-269",
			})
		}
	}
	return findings, obs
}

func probeInjection(ctx context.Context, ws *wsConn, cfg Config) []Finding {
	var findings []Finding
	payloads := []string{
		`' OR 1=1--`,
		`{{7*191}}`,
		`<x/>`,
		`{"broken":`,
	}
	for i, p := range payloads {
		if ctx.Err() != nil {
			return findings
		}
		if i >= cfg.MaxFrames {
			break
		}
		if err := ws.writeText(p); err != nil {
			return findings
		}
		_, resp, err := ws.readMessage(minDuration(cfg.Timeout, 750*time.Millisecond))
		if err != nil {
			if isTimeout(err) || errorsIsEOF(err) {
				continue
			}
			return findings
		}
		lr := strings.ToLower(string(resp))
		echoed := strings.Contains(lr, strings.ToLower(p)) || strings.Contains(string(resp), p)
		sqlErr := strings.Contains(lr, "sql") || strings.Contains(lr, "syntax error") || strings.Contains(lr, "sqlite") || strings.Contains(lr, "postgres") || strings.Contains(lr, "mysql") || strings.Contains(lr, "ora-")
		// Template evaluation: {{7*191}} renders to 1337. The result is only
		// evidence as a standalone token - a price like 1337.50 or an id
		// containing 1337 must not trigger.
		evaluated := !strings.Contains(string(resp), "{{7*191}}") && containsStandaloneToken(string(resp), "1337")
		if echoed || sqlErr || evaluated {
			findings = appendIfMissing(findings, Finding{
				ID:       "frame-injection-echo",
				Severity: "medium",
				Title:    "WebSocket frame injection payload echoed/evaluated",
				Evidence: "injection probe triggered response: " + evidenceFromResponse(resp, cfg),
				CWE:      "CWE-74",
			})
			return findings
		}
	}
	return findings
}

// containsStandaloneToken reports whether num appears in s as a standalone
// value: not glued to digits, letters, a decimal point, a dash or a slash.
func containsStandaloneToken(s, num string) bool {
	glue := func(b byte) bool {
		return isWordByte(b) || b == '.' || b == '-' || b == '/'
	}
	for off := 0; ; {
		i := strings.Index(s[off:], num)
		if i < 0 {
			return false
		}
		i += off
		var before, after byte = ' ', ' '
		if i > 0 {
			before = s[i-1]
		}
		if i+len(num) < len(s) {
			after = s[i+len(num)]
		}
		if !glue(before) && !glue(after) {
			return true
		}
		off = i + len(num)
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

func probeBurst(ctx context.Context, ws *wsConn, cfg Config) Finding {
	sent := 0
	refused := false
	for i := 0; i < cfg.MaxBurst; i++ {
		if ctx.Err() != nil {
			break
		}
		// alternate ping and small text frame
		var err error
		if i%2 == 0 {
			err = ws.writePing()
		} else {
			err = ws.writeText("ping")
		}
		if err != nil {
			refused = true
			break
		}
		sent++
	}
	// try to read a short response; refusal may manifest as close/error
	_ = ws.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, resp, err := ws.readMessage(200 * time.Millisecond)
	if err != nil {
		if errorsIsEOF(err) {
			// explicit close after burst is a refusal/limiter signal
			refused = true
		} else if !isTimeout(err) {
			lower := strings.ToLower(err.Error())
			if strings.Contains(lower, "429") || strings.Contains(lower, "rate") || strings.Contains(lower, "policy") || strings.Contains(lower, "close") || strings.Contains(lower, "reset") || strings.Contains(lower, "broken pipe") || strings.Contains(lower, "forcibly") {
				refused = true
			}
		}
	} else {
		lr := strings.ToLower(string(resp))
		if strings.Contains(lr, "429") || strings.Contains(lr, "rate limit") || strings.Contains(lr, "too many") || strings.Contains(lr, "too_many") || strings.Contains(lr, "policy violation") {
			refused = true
		}
	}
	if refused {
		return Finding{
			ID:       "frame-rate-limited",
			Severity: "info",
			Title:    "WebSocket burst was rate-limited or refused",
			Evidence: fmt.Sprintf("burst sent=%d maxBurst=%d; server refused/closed with limiter signal", sent, cfg.MaxBurst),
		}
	}
	return Finding{
		ID:       "no-frame-rate-limit",
		Severity: "info",
		Title:    "No WebSocket frame rate limiting observed",
		Evidence: fmt.Sprintf("burst sent=%d maxBurst=%d; no refusal/close observed", sent, cfg.MaxBurst),
	}
}

func evidenceFromResponse(resp []byte, cfg Config) string {
	b := resp
	if len(b) > maxEvidenceBytes {
		b = b[:maxEvidenceBytes]
	}
	s := string(b)
	s = redactText(s, cfg)
	// final hardening: mask obvious token-like long base64/jwt segments
	s = maskTokenLike(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func appendIfMissing(findings []Finding, f Finding) []Finding {
	for _, x := range findings {
		if x.ID == f.ID {
			return findings
		}
	}
	return append(findings, f)
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if a < b {
		return a
	}
	return b
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(netError); ok && ne.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline")
}

type netError interface {
	Timeout() bool
}

func errorsIsEOF(err error) bool {
	if err == nil {
		return false
	}
	if err == io.EOF {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "eof")
}
