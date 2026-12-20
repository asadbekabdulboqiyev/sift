package wssec

import (
	"regexp"
	"strings"
)

var (
	longB64Like = regexp.MustCompile(`[A-Za-z0-9_\-]{24,}={0,2}`)
	jwtLike     = regexp.MustCompile(`[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)
	bearerLike  = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._\-]+`)
)

func redactText(s string, cfg Config) string {
	out := s
	// redact configured header values
	for k, vals := range cfg.Headers {
		_ = k
		for _, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" || len(v) < 4 {
				continue
			}
			out = strings.ReplaceAll(out, v, "[REDACTED]")
		}
	}
	// redact origin if it somehow contains sensitive stuff? no, but keep safe
	out = maskTokenLike(out)
	return out
}

func maskTokenLike(s string) string {
	out := jwtLike.ReplaceAllString(s, "[REDACTED]")
	out = bearerLike.ReplaceAllString(out, "Bearer [REDACTED]")
	out = longB64Like.ReplaceAllStringFunc(out, func(m string) string {
		// keep shortish markers but redact long token-like runs
		if len(m) >= 24 {
			return "[REDACTED]"
		}
		return m
	})
	return out
}
