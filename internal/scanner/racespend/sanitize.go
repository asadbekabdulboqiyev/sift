package racespend

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

var (
	// tokenPattern matches common secret/token-shaped values in text.
	tokenPattern = regexp.MustCompile(`(?i)(bearer\s+[a-z0-9._\-]+|basic\s+[a-z0-9+/=]+|[a-z0-9_\-]{24,}\.[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,}|sk_[a-z0-9]{16,}|rk_[a-z0-9]{16,}|eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,})`)
	// kvSecretPattern redacts key=value or "key":"value" pairs for
	// common secret field names in body excerpts.
	kvSecretPattern = regexp.MustCompile(`(?i)("?(?:authorization|cookie|set-cookie|token|access_token|refresh_token|secret|password|api[_-]?key|session|idempotency-key)"?\s*[:=]\s*)("[^"]*"|'[^']*'|(?:(?:bearer|basic)\s+)?[^\s,;&]+)`)
)

var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"api-key":             {},
	"x-auth-token":        {},
	"x-csrf-token":        {},
	"x-session-token":     {},
}

// SanitizeHeaders returns a copy of headers with sensitive values redacted.
// It is safe to call on nil maps.
func SanitizeHeaders(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ck := http.CanonicalHeaderKey(k)
		if _, ok := sensitiveHeaders[strings.ToLower(strings.TrimSpace(k))]; ok {
			out[ck] = "[REDACTED]"
			continue
		}
		out[ck] = SanitizeText(h[k])
	}
	return out
}

// SanitizeText redacts token-shaped values and common secret key/value
// pairs from arbitrary text. It never panics on malformed input.
func SanitizeText(s string) string {
	if s == "" {
		return s
	}
	redacted := kvSecretPattern.ReplaceAllString(s, `${1}"[REDACTED]"`)
	redacted = tokenPattern.ReplaceAllString(redacted, "[REDACTED]")
	return redacted
}

func sanitizeBodyExcerpt(body []byte, limit int) string {
	if len(body) == 0 {
		return ""
	}
	if limit <= 0 || limit > len(body) {
		limit = len(body)
	}
	// Trim to a valid-ish UTF-8 boundary by backing off from limit when
	// we land in the middle of a continuation byte.
	b := body[:limit]
	for len(b) > 0 && b[len(b)-1]&0xc0 == 0x80 {
		b = b[:len(b)-1]
	}
	s := string(b)
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	return SanitizeText(s)
}
