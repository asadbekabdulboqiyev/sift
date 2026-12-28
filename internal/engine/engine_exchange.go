package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// engine_exchange.go - one HTTP exchange for a user: building the client
// for the step, reading the body through the pool, and classifying the
// error when it fails.

// readBodyPooled drains r into a pooled buffer, reading at most bodyReadLimit
// bytes (same limit as before). The returned *ReusableBuffer must be released
// with ReleaseBuffer once its bytes are no longer needed; callers that need
// the body to outlive the buffer must copy it first. hint is a Content-Length
// hint so the pool picks an appropriately sized tier on the first read.
func readBodyPooled(r io.Reader, hint int) (*ReusableBuffer, error) {
	rb := GetBufferMin(hint)
	buf := rb.Bytes()[:0]
	total := 0
	for {
		avail := cap(buf) - total
		if avail <= 0 {
			// Body larger than the biggest pool tier: read the remainder into
			// a fresh slice (a rare path that the pool intentionally does not
			// absorb; ReleaseBuffer still handles it via put's default case).
			rest, err := io.ReadAll(io.LimitReader(r, int64(bodyReadLimit-total)))
			if err != nil {
				return rb, err
			}
			buf = append(buf, rest...)
			rb.buf = buf
			return rb, nil
		}
		n, err := r.Read(buf[total:cap(buf)])
		total += n
		buf = buf[:total]
		if err != nil {
			if err == io.EOF {
				break
			}
			return rb, err
		}
		if total >= bodyReadLimit {
			break
		}
		// Content-Length is known and satisfied: the next read would only
		// return EOF. Skipping it removes one syscall per response (the
		// body is bounded by its declared length, so nothing is left
		// unread and the keep-alive connection stays reusable).
		if hint > 0 && total >= hint {
			break
		}
	}
	rb.buf = buf
	return rb, nil
}

// httpClientForUser performs one HTTP exchange. When a per-user cookie jar is
// active, Set-Cookie responses are stored and replayed on later requests,
// enabling realistic multi-step authenticated flows. The response body is
// read through the tiered buffer pool (see buffer_pool.go) so the hot path
// performs zero heap allocations for typical small responses; assertion and
// extract logic is unchanged.
func (e *Engine) httpClientForUser(userIndex int, ctx context.Context, fullURL string, step config.Step, vars map[string]string, timeout time.Duration) (stepResult, []byte) {
	return e.httpExchangeForUser(userIndex, ctx, fullURL, step, vars, timeout, false)
}

func (e *Engine) http3ClientForUser(userIndex int, ctx context.Context, fullURL string, step config.Step, vars map[string]string, timeout time.Duration) (stepResult, []byte) {
	return e.httpExchangeForUser(userIndex, ctx, fullURL, step, vars, timeout, true)
}

func (e *Engine) httpExchangeForUser(userIndex int, ctx context.Context, fullURL string, step config.Step, vars map[string]string, timeout time.Duration, h3 bool) (stepResult, []byte) {
	// http.Client.Timeout already bounds every exchange with e.timeout, so a
	// per-request context (one allocation) is only created when a step
	// overrides the timeout. Skipping it on the common path removes a
	// context.WithTimeout allocation per request.
	reqCtx := ctx
	cancel := func() {}
	if step.Timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	// The request struct, its URL and the body reader are pooled: at 100k RPS
	// the net/http Request/URL/context machinery was the largest client-side
	// garbage source. Release happens after resp.Body.Close() (defer order),
	// which is the point after which net/http promises not to read the request.
	hx := acquireHotExchange()
	defer releaseHotExchange(hx)
	req := &hx.req

	u, err := e.urlFor(fullURL, &hx.url)
	if err != nil {
		return stepResult{errName: errOther}, nil
	}
	req.Method = step.Method
	req.URL = u
	req.Host = u.Host
	req.Proto = "HTTP/1.1"
	req.ProtoMajor = 1
	req.ProtoMinor = 1

	// Recycle the outbound header map: at 100k RPS a fresh map per request is
	// the largest remaining per-request allocation. It is returned once Do
	// completes, when the transport no longer reads the request.
	hdr := acquireRequestHeader()
	defer releaseRequestHeader(hdr)
	req.Header = hdr
	// Direct map writes (instead of Header.Set, which always allocates a new
	// []string) reuse the pooled value slices.
	hdr[userAgentKey] = append(hdr[userAgentKey][:0], defaultUserAgent)
	for k, v := range step.Headers {
		ck := canonicalHeaderKey(k)
		// A direct map write skips Header.Set's per-call canonicalization.
		hdr[ck] = append(hdr[ck][:0], render(v, vars))
	}
	if step.Body != "" {
		hx.body.s = renderBody(step.Body, vars)
		hx.body.i = 0
		req.Body = &hx.body
		req.ContentLength = int64(len(hx.body.s))
		bodyStr := hx.body.s
		// Only needed when a redirect has to replay the body; the closure
		// costs one allocation on body-carrying requests, never on GETs.
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
		hdr[contentTypeKey] = append(hdr[contentTypeKey][:0], "application/json")
	}
	// Attach the per-request context without net/http's Request allocation:
	// WithContext's result is copied into the pooled struct and the copy does
	// not escape (verified by BenchmarkEngineHotPathAlloc).
	if reqCtx != nil {
		*req = *req.WithContext(reqCtx)
	}

	start := time.Now()
	// Plain HTTP/1.1 requests go through the fast client when it is
	// installed; everything else (HTTP/3, bodies it cannot carry, proxies)
	// stays on net/http or the h3 transport.
	if !h3 && e.fastEligible(req) {
		return e.fastExchange(hx, req, step, vars, userIndex, reqCtx, timeout, start)
	}
	client := e.clientForJar(userIndex)
	if h3 {
		// HTTP/3 runs over QUIC/UDP: pre-warmed TCP clients cannot serve it.
		// Clone the per-user client (keeping its cookie jar) onto the shared
		// H3 transport, whose connection pool is the concurrency unit.
		if e.http3Transport != nil {
			clone := *client
			clone.Transport = e.http3Transport
			client = &clone
		}
	} else if client == e.client {
		// Prefer a pre-warmed client (established TCP+TLS) when no per-user
		// cookie jar is required; the round-robin ring distributes them evenly.
		if pw := e.prewarmed.get(); pw != nil {
			client = pw
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return classifyError(err, time.Since(start)), nil
	}
	// The response holds a pointer to the request; drop it before the request
	// goes back to the pool (nothing in this function reads it afterwards).
	resp.Request = nil
	defer func() { _ = resp.Body.Close() }()

	// The body only needs to outlive this function when the caller will run
	// assertions or capture against it. In the common benchmark path (no
	// assertions, no capture) the body is drained into a pooled buffer and
	// discarded, which keeps the keep-alive connection reusable without a
	// single heap allocation.
	hint := 0
	if resp.ContentLength > 0 && resp.ContentLength < int64(bodyReadLimit) {
		hint = int(resp.ContentLength)
	}
	pooled, readErr := readBodyPooled(resp.Body, hint)
	if readErr != nil {
		res := classifyError(readErr, time.Since(start))
		ReleaseBuffer(pooled)
		return res, nil
	}

	return e.finishExchange(step, vars, resp.StatusCode, resp.Header.Get, pooled.Bytes(), start, func() { ReleaseBuffer(pooled) })
}

// finishExchange runs the post-response bookkeeping shared by the net/http
// and fastclient paths: sampled response DLP, status classification, variable
// extracts, and the body-copy rule (assertions/capture need the exact bytes).
// release hands the body buffer back.
func (e *Engine) finishExchange(step config.Step, vars map[string]string, status int, getHeader func(string) string, body []byte, start time.Time, release func()) (stepResult, []byte) {
	// Sampled response DLP (see RunOptions.ResponseDLP): one in every
	// dlpSampleEvery responses hands a bounded 8KB prefix of the body to the
	// inspector, without a copy. Disabled costs one nil check; enabled costs
	// one atomic increment on the unsampled path.
	if e.responseDLP != nil && e.dlpSeen.Add(1)%dlpSampleEvery == 0 {
		sample := body
		if len(sample) > dlpSampleLimit {
			sample = sample[:dlpSampleLimit]
		}
		e.responseDLP(sample)
	}

	var errName string
	switch {
	case status >= 500:
		errName = errStatus5xx
	case status >= 400:
		errName = errStatus4xx
	}
	if errName == "" {
		for _, ex := range step.Extract {
			value, exErr := extractValue(ex.From, ex.Path, body, getHeader(ex.Path))
			if exErr != nil {
				errName = errExtract
				break
			}
			vars[ex.Name] = value
		}
	}
	latency := time.Since(start)

	needBody := e.capture != nil || len(step.Assertions) > 0
	var bodyCopy []byte
	if needBody {
		// Copy before the buffer is released: assertions/capture run in the
		// caller and must see the exact body bytes.
		bodyCopy = append([]byte(nil), body...)
	}
	release()
	return stepResult{latency: latency, status: status, errName: errName, nonce: getHeader("X-Sift-Nonce")}, bodyCopy
}

func classifyError(err error, elapsed time.Duration) stepResult {
	switch {
	case errors.Is(err, context.Canceled):
		return stepResult{errName: errCanceled}
	case errors.Is(err, context.DeadlineExceeded):
		return stepResult{latency: elapsed, errName: errTimeout}
	}
	if errors.Is(err, errRedirectLimitReached) {
		return stepResult{latency: elapsed, errName: errRedirectLimit}
	}

	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Unwrap()
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return stepResult{latency: elapsed, errName: errTimeout}
		}
		return stepResult{latency: elapsed, errName: errConnection}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return stepResult{latency: elapsed, errName: errConnection}
	}
	return stepResult{latency: elapsed, errName: errOther}
}
