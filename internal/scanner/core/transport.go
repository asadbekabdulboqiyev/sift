// Package core provides low-level scanner primitives. transport.go adds a
// single, fingerprint-aware HTTP client constructor so every scanner
// subpackage (Guard, crawler, vuln_scanner, dirbust, sslscan, pentest helpers)
// presents a consistent TLS ClientHello instead of Go's distinctive hello.
package core

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
)

// NewHTTPClient builds an *http.Client that, when profile is non-empty,
// performs the TLS handshake with uTLS presenting the given ClientHello
// fingerprint (chrome_133, firefox, safari, ...). It also attaches the
// matching browser User-Agent and Client Hint headers so the TLS fingerprint
// and the HTTP headers tell the same story.
//
// timeout bounds each request; insecure skips server certificate verification
// (used against self-signed lab targets, never production).
func NewHTTPClient(profile fingerprint.Profile, timeout time.Duration, insecure bool) *http.Client {
	return NewHTTPClientWithControl(profile, timeout, insecure, nil)
}

// NewHTTPClientWithControl is NewHTTPClient with a dial-time check installed on
// every connection, including the uTLS one. control runs with the peer address
// already resolved, so a caller can refuse an address the authorization check
// did not approve. Nil behaves exactly like NewHTTPClient.
func NewHTTPClientWithControl(profile fingerprint.Profile, timeout time.Duration, insecure bool, control func(network, address string, c syscall.RawConn) error) *http.Client {
	return NewHTTPClientWithTransportHook(profile, timeout, insecure, control, nil)
}

// NewHTTPClientWithTransportHook is NewHTTPClientWithControl plus a hook that
// customizes the transport before the client is returned. It is how the pentest
// path installs mTLS material (and any dial-time wrapper) on every scanner
// client without changing each scanner's signature.
func NewHTTPClientWithTransportHook(profile fingerprint.Profile, timeout time.Duration, insecure bool, control func(network, address string, c syscall.RawConn) error, hook func(*http.Transport) error) *http.Client {
	if profile == fingerprint.Default {
		profile = DefaultFingerprint
	}

	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: control}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecure, // #nosec G402 -- caller opts in for authorized scanner targets
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(32),
		},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// Only install the uTLS dialer when a real fingerprint profile is active.
	// The empty/default profile keeps Go's stock TLS hello (no masquerading).
	if profile != fingerprint.Default {
		tr.DialTLSContext = fingerprint.NewDialer(fingerprint.Options{
			Fingerprint:        profile,
			Dialer:             net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: control},
			InsecureSkipVerify: insecure, // #nosec G402 -- caller opts in for authorized scanner targets
			// ForceAttemptHTTP2 is false above, and Go cannot negotiate h2 over a
			// custom DialTLSContext (the recovered tlsState is nil). Offering h2
			// makes an h2-capable server select it, then receive HTTP/1.1 bytes.
			NextProtos: []string{"http/1.1"},
		})
	}

	if hook != nil {
		if err := hook(tr); err != nil {
			// Fail closed: a client that cannot carry the requested TLS
			// material must not silently fall back to plaintext-auth.
			return &http.Client{Timeout: timeout, Transport: errorTransport{err: err}}
		}
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Headers cannot be stored on *http.Client; callers apply them per-request
	// via ApplyHeaders, or wrap client.Transport with DefaultHeaderHook.
	return client
}

// errorTransport fails every request with err: the fail-closed transport for
// clients whose TLS material could not be installed.
type errorTransport struct{ err error }

func (t errorTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, t.err }

// DefaultHeaderHook is a RoundTripper wrapper that stamps the profile's
// User-Agent and Client Hints onto every request. Wrap a client's Transport
// with it when headers cannot be set at call time.
type DefaultHeaderHook struct {
	Base    http.RoundTripper
	Profile fingerprint.Profile
}

// RoundTrip stamps the configured profile headers onto req before delegating to Base.
func (h DefaultHeaderHook) RoundTrip(req *http.Request) (*http.Response, error) {
	base := h.Base
	if base == nil {
		base = http.DefaultTransport
	}
	ApplyHeaders(req, h.Profile)
	return base.RoundTrip(req)
}

// ApplyHeaders stamps the profile's UA and Client Hints onto req. Call before
// client.Do(req).
func ApplyHeaders(req *http.Request, profile fingerprint.Profile) {
	if req.Header.Get("User-Agent") == "" {
		if ua := fingerprint.UAFor(profile); ua != "" {
			req.Header.Set("User-Agent", ua)
		}
	}
	for k, v := range fingerprint.HeadersFor(profile) {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
}

// SameHost reports whether two URLs identify the same host for scope
// purposes. It is the shared host-identity primitive used by the crawl and
// passive-check code paths so both agree on what "same host" means without
// duplicating the comparison at every call site.
//
// The contract, made explicit because the previous implementation compared
// Host (which carries the port) while the comment claimed it ignored it:
//
//   - host names compare case-insensitively;
//   - two explicit different ports are different services and never match —
//     this is what keeps a crawler on 127.0.0.1:8080 from wandering to
//     127.0.0.1:9090;
//   - an absent port matches an absent port, and also matches the scheme's
//     default (80/443): https://example.com and https://example.com:443 are
//     the same site, and a plain link must not be classified offsite because a
//     server wrote the default port into it;
//   - an absent port never matches a non-default explicit port;
//   - scheme is not compared directly, so http://example.com and
//     https://example.com are the same host and an http→https redirect stays
//     in scope;
//   - a nil URL or one with no host is never the same host as anything.
func SameHost(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	ha, hb := a.Hostname(), b.Hostname()
	if ha == "" || hb == "" {
		return false
	}
	if !strings.EqualFold(ha, hb) {
		return false
	}
	return portsCompatible(a.Port(), b.Port())
}

// portsCompatible implements the port half of SameHost's contract.
func portsCompatible(pa, pb string) bool {
	switch {
	case pa == "" && pb == "":
		return true
	case pa == "":
		return isDefaultPort(pb)
	case pb == "":
		return isDefaultPort(pa)
	default:
		return pa == pb
	}
}

// isDefaultPort reports whether p is a scheme default port. Scheme is not
// consulted on purpose: a URL that omits its port is assumed to be its
// scheme's default, and both defaults are accepted so an http↔https pair
// compares equal.
func isDefaultPort(p string) bool {
	return p == "80" || p == "443"
}
