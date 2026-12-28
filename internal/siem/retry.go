package siem

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// parseRetryAfter interprets a Retry-After header value, which may be either a
// non-negative integer number of seconds or an HTTP-date. It returns the delay
// and whether the header was present and well-formed.
func parseRetryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}

	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		// Clamp before multiplying: a large server-supplied value can otherwise
		// overflow time.Duration and turn into a negative (immediate) delay.
		if int64(secs) > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(secs) * time.Second, true
	}

	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0, true // already elapsed: retry immediately
		}
		if d > maxRetryAfter {
			return maxRetryAfter, true
		}
		return d, true
	}

	return 0, false
}
