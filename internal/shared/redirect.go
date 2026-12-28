package shared

// redirect.go holds the one origin-pinning rule shared by every redirect
// guard in the tree (auth session, scanner crawler, dashboard crawler).
// Keeping this rule in one place prevents one client from pinning the scheme
// while another silently reverts to a host-only comparison.

import "net/http"

// SameOriginRedirect reports whether a redirect may be followed: it compares
// the target against the *first* request in via and returns
// http.ErrUseLastResponse when the origin changed.
//
// Scheme is part of the origin. A same-host HTTPS -> HTTP redirect is refused
// just like a foreign host, because any client carrying credentials (injected
// headers, cookies, or a cookie jar) would otherwise replay them in plaintext.
//
// An empty via is allowed: net/http invokes CheckRedirect only after a hop,
// but callers and tests may invoke guards directly. Malformed nil inputs fail
// closed. The redirect-count cap is deliberately left to each caller, since
// it is a separate policy with a client-specific limit and message.
func SameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if req == nil || req.URL == nil || via[0] == nil || via[0].URL == nil {
		return http.ErrUseLastResponse
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return http.ErrUseLastResponse
	}
	return nil
}
