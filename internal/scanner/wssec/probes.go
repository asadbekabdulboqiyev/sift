package wssec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

func probeFrameAccess(ctx context.Context, ws *wsConn, cfg Config) []Finding {
	var findings []Finding
	payloads := []string{
		`{"action":"subscribe","account":"balance"}`,
		`{"action":"subscribe","account":"admin"}`,
		`{"action":"subscribe","channel":"payments"}`,
		`{"action":"subscribe","account":"balance","role":"admin"}`,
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
		op, resp, err := ws.readMessage(minDuration(cfg.Timeout, 750*time.Millisecond))
		if err != nil {
			// timeout/no response/close -> no evidence of access
			if isTimeout(err) || errorsIsEOF(err) {
				continue
			}
			// protocol error: we closed, stop probing
			return findings
		}
		if op != opText && op != opBinary {
			continue
		}
		if isDataAnswer(resp) {
			ev := evidenceFromResponse(resp, cfg)
			findings = appendIfMissing(findings, Finding{
				ID:       "unauth-frame-access",
				Severity: "high",
				Title:    "WebSocket frame accepted without proper authorization",
				Evidence: "server returned data for privileged subscription/action: " + ev,
				CWE:      "CWE-284",
			})
			// privilege escalation if role/admin payload got data or response indicates admin role
			lp := strings.ToLower(p)
			lr := strings.ToLower(string(resp))
			if strings.Contains(lp, "\"role\":\"admin\"") || strings.Contains(lp, "\"account\":\"admin\"") || strings.Contains(lr, "admin") || strings.Contains(lr, "role") {
				findings = appendIfMissing(findings, Finding{
					ID:       "privilege-escalation-frame",
					Severity: "medium",
					Title:    "WebSocket privileged frame accepted (possible role escalation)",
					Evidence: "privileged/admin frame returned data: " + ev,
					CWE:      "CWE-269",
				})
			}
		}
	}
	return findings
}

func probeInjection(ctx context.Context, ws *wsConn, cfg Config) []Finding {
	var findings []Finding
	payloads := []string{
		`' OR 1=1--`,
		`{{7*7}}`,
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
		lp := strings.ToLower(p)
		echoed := strings.Contains(lr, lp) || strings.Contains(string(resp), p)
		sqlErr := strings.Contains(lr, "sql") || strings.Contains(lr, "syntax error") || strings.Contains(lr, "sqlite") || strings.Contains(lr, "postgres") || strings.Contains(lr, "mysql") || strings.Contains(lr, "ora-")
		evaluated := strings.Contains(string(resp), "49")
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

func isDataAnswer(payload []byte) bool {
	trim := strings.TrimSpace(string(payload))
	if trim == "" {
		return false
	}
	// JSON error object is not data access
	var obj map[string]any
	if err := json.Unmarshal(payload, &obj); err == nil {
		// error-shaped
		if _, hasErr := obj["error"]; hasErr {
			// if error is explicitly false/null maybe data; but be conservative
			switch v := obj["error"].(type) {
			case bool:
				if v {
					return false
				}
			case string:
				if strings.TrimSpace(v) != "" {
					return false
				}
			case map[string]any:
				return false
			default:
				// non-empty error field
				return false
			}
		}
		if status, ok := obj["status"].(string); ok {
			s := strings.ToLower(status)
			if s == "error" || s == "denied" || s == "unauthorized" || s == "forbidden" {
				return false
			}
		}
		// looks like data (e.g. balance/account/result)
		for _, k := range []string{"balance", "account", "accounts", "data", "result", "amount", "ok", "subscribed", "role", "admin"} {
			if _, ok := obj[k]; ok {
				return true
			}
		}
		// a non-error JSON object with any other keys can still be data; accept if not explicitly denied
		if len(obj) > 0 {
			// avoid counting {"message":"unauthorized"}
			if msg, ok := obj["message"].(string); ok {
				m := strings.ToLower(msg)
				if strings.Contains(m, "unauthor") || strings.Contains(m, "forbidden") || strings.Contains(m, "denied") || strings.Contains(m, "auth") {
					return false
				}
			}
			return true
		}
		return false
	}
	// non-JSON: treat as data only if it doesn't look like an error
	lower := strings.ToLower(trim)
	for _, bad := range []string{"error", "unauthor", "forbidden", "denied", "invalid", "bad request"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	// small bounded textual response could be data
	return true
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
