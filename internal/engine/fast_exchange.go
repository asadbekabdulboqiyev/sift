package engine

// fast_exchange.go - the stdlib-only HTTP/1.1 fast path.
//
// internal/fastclient reuses the connection, the request serialization
// buffer, the response header arena and the body buffer, so one plaintext GET
// costs a few allocations instead of net/http's ~78. It is used only for
// bodyless plaintext requests when nothing above the socket is customised
// (see NewWithTransport); every other request keeps the net/http path, and
// both paths share the same post-response bookkeeping (finishExchange), so
// DLP sampling, status classification, extracts and the body-copy rule
// cannot drift between them.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/fastclient"
)

// fastEligible reports whether this request may take the fast path. An
// environment proxy (or any configured one) disqualifies it: the fast client
// dials the target directly and must never bypass a proxy.
func (e *Engine) fastEligible(req *http.Request) bool {
	if e.fast == nil || req == nil || req.URL == nil {
		return false
	}
	switch req.URL.Scheme {
	case "http":
	case "https":
		if e.fast.TLSConfig == nil {
			return false // fingerprinting or no reusable TLS policy
		}
	default:
		return false
	}
	// net/http turns URL userinfo into a Basic Authorization header; the
	// fast path does not, so such a URL stays on net/http rather than
	// silently losing the credential.
	if req.URL.User != nil {
		return false
	}
	if e.transport != nil && e.transport.Proxy != nil {
		if proxyURL, err := e.transport.Proxy(req); err != nil || proxyURL != nil {
			return false
		}
	}
	return true
}

// fastExchange performs one request through the fast client.
func (e *Engine) fastExchange(hx *hotExchange, req *http.Request, step config.Step, vars map[string]string, userIndex int, ctx context.Context, timeout time.Duration, start time.Time) (stepResult, []byte) {
	fr := &hx.fastReq
	fr.Method = req.Method
	fr.URL = req.URL
	fr.Timeout = timeout
	fr.MaxBody = bodyReadLimit
	// The rendered body already lives in the pooled exchange: hand it over
	// without a copy. A bodyless request must not inherit a previous one.
	fr.Body = nil
	if hx.body.s != "" {
		fr.Body = []byte(hx.body.s)
	}
	fr.Header = hx.fastHeaders[:0]
	for k, vv := range req.Header {
		for _, v := range vv {
			fr.Header = append(fr.Header, fastclient.RequestField{Name: k, Value: v})
		}
	}
	var jar http.CookieJar
	if e.keepAlive {
		jar = e.cookieJarFor(userIndex)
	}
	if jar != nil {
		if cookies := jar.Cookies(req.URL); len(cookies) > 0 {
			var b strings.Builder
			for i, ck := range cookies {
				if i > 0 {
					b.WriteString("; ")
				}
				b.WriteString(ck.Name)
				b.WriteByte('=')
				b.WriteString(ck.Value)
			}
			fr.Header = append(fr.Header, fastclient.RequestField{Name: "Cookie", Value: b.String()})
		}
	}
	hx.fastHeaders = fr.Header

	e.fastExchanges.Add(1)
	body, _, err := e.fast.Exchange(ctx, fr, &hx.fastResp, hx.fastBuf)
	if err != nil {
		return classifyError(err, time.Since(start)), nil
	}
	hx.fastBuf = body
	if jar != nil {
		if sc := hx.fastResp.Values("Set-Cookie"); len(sc) > 0 {
			jar.SetCookies(req.URL, (&http.Response{Header: http.Header{"Set-Cookie": sc}}).Cookies())
		}
	}
	return e.finishExchange(step, vars, hx.fastResp.StatusCode, hx.fastResp.Get, body, start, func() {})
}
