package shared

// redirect_test.go — the single origin-pinning rule used by every redirect
// guard in the tree. Scheme is part of the origin: a same-host HTTPS -> HTTP
// hop would replay credentials in plaintext, so it must be refused exactly
// like a hop to a foreign host.

import (
	"net/http"
	"net/url"
	"testing"
)

func mustRedirectURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

// TestSameOriginRedirectMatrix is the full allow/refuse matrix for the helper.
func TestSameOriginRedirectMatrix(t *testing.T) {
	tests := []struct {
		name, via, target string
		wantErr           error
	}{
		{"same origin http to http is allowed", "http://target.example/start", "http://target.example/next", nil},
		{"same origin https to https is allowed", "https://target.example/start", "https://target.example/next", nil},
		{"same host https to http downgrade is refused", "https://target.example/start", "http://target.example/leak", http.ErrUseLastResponse},
		{"same host http to https upgrade is refused", "http://target.example/start", "https://target.example/leak", http.ErrUseLastResponse},
		{"foreign host same scheme is refused", "https://target.example/start", "https://evil.example/leak", http.ErrUseLastResponse},
		{"foreign host with downgrade is refused", "https://target.example/start", "http://evil.example/leak", http.ErrUseLastResponse},
		{"same host different port is refused", "https://target.example/start", "https://target.example:8443/leak", http.ErrUseLastResponse},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{URL: mustRedirectURL(t, tc.target)}
			via := []*http.Request{{URL: mustRedirectURL(t, tc.via)}}
			err := SameOriginRedirect(req, via)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("SameOriginRedirect = %v, want the redirect to be allowed", err)
				}
				return
			}
			if err != tc.wantErr {
				t.Fatalf("SameOriginRedirect = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestSameOriginRedirectEmptyHistory proves the helper is safe with no via
// history: net/http calls CheckRedirect only after a hop, but callers and
// tests invoke guards directly and must not panic or block there.
func TestSameOriginRedirectEmptyHistory(t *testing.T) {
	req := &http.Request{URL: mustRedirectURL(t, "https://target.example/next")}
	if err := SameOriginRedirect(req, nil); err != nil {
		t.Fatalf("SameOriginRedirect(req, nil) = %v, want nil", err)
	}
	if err := SameOriginRedirect(req, []*http.Request{}); err != nil {
		t.Fatalf("SameOriginRedirect(req, empty) = %v, want nil", err)
	}
}

// TestSameOriginRedirectPinsFirstHop proves the comparison is against via[0],
// not the immediately preceding hop, so a chain that leaves and returns to the
// original origin cannot slip past the guard.
func TestSameOriginRedirectPinsFirstHop(t *testing.T) {
	req := &http.Request{URL: mustRedirectURL(t, "https://target.example/final")}
	via := []*http.Request{
		{URL: mustRedirectURL(t, "https://target.example/start")},
		{URL: mustRedirectURL(t, "https://evil.example/middle")},
	}
	if err := SameOriginRedirect(req, via); err != nil {
		t.Fatalf("SameOriginRedirect = %v, want nil for the original origin", err)
	}
}

// TestSameOriginRedirectIgnoresHopCount documents that the helper only checks
// the origin; the per-client redirect cap stays in each caller.
func TestSameOriginRedirectIgnoresHopCount(t *testing.T) {
	req := &http.Request{URL: mustRedirectURL(t, "https://target.example/next")}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = &http.Request{URL: mustRedirectURL(t, "https://target.example/hop")}
	}
	if err := SameOriginRedirect(req, via); err != nil {
		t.Fatalf("SameOriginRedirect = %v, want the helper to ignore hop count", err)
	}
}
