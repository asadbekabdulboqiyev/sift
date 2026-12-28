package engine

// hotpath_pool.go - sync.Pool recyclers for per-request objects.
//
// At 100k+ RPS the load engine's garbage is dominated by small, short-lived
// objects created once per exchange: the outbound header map and the attested
// metric sample. Each one is a handful of bytes, but at that rate they turn
// into gigabytes per minute of young-generation garbage and show up as p99
// tail-latency jitter when the GC runs during a request. The pools below hand
// those objects back after every use so steady-state runs allocate a bounded
// number of objects per virtual user instead of one per request.
//
// Response bodies are already recycled by the tiered BufferPool
// (buffer_pool.go); this file covers the remaining two hot-path objects.
//
// A pooled object must never escape its borrower: release happens on the same
// goroutine, immediately after the consumer returns.

import (
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/fastclient"
)

// requestHeaderPool recycles outbound http.Header maps. The map is cleared on
// both borrow and return so a pooled header can never leak a value (or the
// string it references) from one request into the next.
var requestHeaderPool = sync.Pool{
	New: func() any { return make(http.Header, 8) },
}

// samplePool recycles *Sample values for sinks that implement SampleSinkPtr.
var samplePool = sync.Pool{
	New: func() any { return new(Sample) },
}

// hotExchange is the pooled per-request state: the http.Request struct itself,
// the URL it points at and a reusable body reader. net/http may read request
// fields in another goroutine until the response body is closed, so the object
// is only returned to the pool after resp.Body.Close() (defer order in
// engine_exchange.go guarantees that).
type hotExchange struct {
	req  http.Request
	url  url.URL
	body stringBody
	// fast path state (see fast_exchange.go): reused across requests so the
	// serialization buffer, the response arena and the body buffer never
	// allocate again once warm.
	fastReq     fastclient.Request
	fastResp    fastclient.Response
	fastHeaders []fastclient.RequestField
	fastBuf     []byte
}

// stringBody is a pooled io.ReadCloser over a rendered request body. Close is
// deliberately stateless: the transport is allowed to close a request body
// asynchronously after Do returns, and a Close that wrote fields would race the
// pool's next borrower. The fields are reset when the exchange is released.
type stringBody struct {
	s string
	i int
}

func (b *stringBody) Read(p []byte) (int, error) {
	if b.i >= len(b.s) {
		return 0, io.EOF
	}
	n := copy(p, b.s[b.i:])
	b.i += n
	return n, nil
}

func (b *stringBody) Close() error { return nil }

var hotExchangePool = sync.Pool{
	New: func() any { return new(hotExchange) },
}

// acquireHotExchange borrows a zeroed exchange.
func acquireHotExchange() *hotExchange {
	requestGets.Add(1)
	return hotExchangePool.Get().(*hotExchange)
}

// releaseHotExchange resets every field that could retain a body, header,
// context or URL from the finished request, then returns it to the pool.
func releaseHotExchange(hx *hotExchange) {
	if hx == nil {
		return
	}
	hx.req = http.Request{}
	hx.url = url.URL{}
	hx.body = stringBody{}
	hx.fastReq = fastclient.Request{}
	hx.fastResp = fastclient.Response{}
	hx.fastHeaders = nil
	// Keep a small body buffer for reuse; drop a large one so a single huge
	// response is not pinned in the pool forever.
	if cap(hx.fastBuf) <= 64<<10 {
		hx.fastBuf = hx.fastBuf[:0]
	} else {
		hx.fastBuf = nil
	}
	requestPuts.Add(1)
	hotExchangePool.Put(hx)
}

// Canonical header keys used by the hot path.
const (
	userAgentKey   = "User-Agent"
	contentTypeKey = "Content-Type"
)

// canonicalHeaderKeyCache memoizes Header.Set's canonicalization. Keys come
// from scenario configuration, so the vocabulary is small and bounded.
var canonicalHeaderKeyCache sync.Map // raw string -> canonical string

// canonicalHeaderKey returns the canonical MIME form of k, cached.
func canonicalHeaderKey(k string) string {
	if v, ok := canonicalHeaderKeyCache.Load(k); ok {
		return v.(string)
	}
	c := textproto.CanonicalMIMEHeaderKey(k)
	canonicalHeaderKeyCache.Store(k, c)
	return c
}

// maxCachedURLs bounds the per-engine parsed-URL cache.
const maxCachedURLs = 1024

// urlCache caches parsed target URLs. Lookups are lock-free (sync.Map); the
// cache is bounded so per-user rendered URLs cannot grow it without limit.
type urlCache struct {
	entries sync.Map // string -> *url.URL
	n       atomic.Int32
	max     int32
}

// urlFor copies the parsed URL for raw into dst, parsing and caching it on the
// first sight. Copying (instead of sharing the pointer) keeps every request's
// URL private to its pooled exchange.
func (e *Engine) urlFor(raw string, dst *url.URL) (*url.URL, error) {
	if v, ok := e.urls.entries.Load(raw); ok {
		*dst = *v.(*url.URL)
		return dst, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	*dst = *u
	e.urls.store(raw, u)
	return dst, nil
}

// store caches one parsed URL while the cache is below its bound.
func (c *urlCache) store(raw string, u *url.URL) {
	if c.max <= 0 || c.n.Load() >= c.max {
		return
	}
	if _, loaded := c.entries.LoadOrStore(raw, u); !loaded {
		c.n.Add(1)
	}
}

// prewarmURLs parses every static step URL once at run startup, so a run with
// no placeholders never calls url.Parse on the hot path. Rendered (dynamic)
// URLs are still cached lazily by urlFor, bounded by maxCachedURLs.
func (e *Engine) prewarmURLs() {
	if e.scenario == nil {
		return
	}
	var walk func(steps []config.Step)
	walk = func(steps []config.Step) {
		for _, step := range steps {
			switch step.Type {
			case "http", "http3", "race_burst", "":
				if step.URL != "" && !strings.Contains(step.URL, "{{") {
					full := step.URL
					if e.scenario.BaseURL != "" {
						full = strings.TrimRight(e.scenario.BaseURL, "/") + "/" + strings.TrimLeft(step.URL, "/")
					}
					if u, err := url.Parse(full); err == nil {
						e.urls.store(full, u)
					}
				}
			}
			if len(step.Steps) > 0 {
				walk(step.Steps)
			}
		}
	}
	walk(e.scenario.Steps)
}

// Hot-path pool counters, exposed for the benchmark and for diagnostics.
var (
	headerGets  atomic.Int64
	headerPuts  atomic.Int64
	sampleGets  atomic.Int64
	samplePuts  atomic.Int64
	requestGets atomic.Int64
	requestPuts atomic.Int64
)

// HotPathPoolStats is a snapshot of the header, sample and request pool counters.
type HotPathPoolStats struct {
	HeaderGets  int64
	HeaderPuts  int64
	SampleGets  int64
	SamplePuts  int64
	RequestGets int64
	RequestPuts int64
}

// HotPathPools returns the current pool counters. Gets minus Puts is the
// number of objects currently borrowed.
func HotPathPools() HotPathPoolStats {
	return HotPathPoolStats{
		HeaderGets:  headerGets.Load(),
		HeaderPuts:  headerPuts.Load(),
		SampleGets:  sampleGets.Load(),
		SamplePuts:  samplePuts.Load(),
		RequestGets: requestGets.Load(),
		RequestPuts: requestPuts.Load(),
	}
}

// resetHotPathPools zeroes the counters (tests and benchmarks).
func resetHotPathPools() {
	headerGets.Store(0)
	headerPuts.Store(0)
	sampleGets.Store(0)
	samplePuts.Store(0)
	requestGets.Store(0)
	requestPuts.Store(0)
}

// acquireRequestHeader borrows a cleared header map. Clearing happens on
// release (with values zeroed), so the borrower gets empty value slices with
// reusable capacity.
func acquireRequestHeader() http.Header {
	headerGets.Add(1)
	return requestHeaderPool.Get().(http.Header)
}

// releaseRequestHeader clears h and returns it to the pool. The canonical key
// and the value slice's backing array are kept for the next request (header
// keys come from configuration, so the vocabulary is bounded), but every value
// string is zeroed first: a pooled header can never leak a value from one
// request into the next.
func releaseRequestHeader(h http.Header) {
	if h == nil {
		return
	}
	for k, vals := range h {
		for i := range vals {
			vals[i] = ""
		}
		h[k] = vals[:0]
	}
	headerPuts.Add(1)
	requestHeaderPool.Put(h)
}

// acquireSample borrows a zeroed sample.
func acquireSample() *Sample {
	sampleGets.Add(1)
	s := samplePool.Get().(*Sample)
	*s = Sample{}
	return s
}

// releaseSample returns a sample to the pool. The pointer must not be used
// afterwards: sinks that receive it through SampleSinkPtr consume it
// synchronously and never retain it.
func releaseSample(s *Sample) {
	if s == nil {
		return
	}
	*s = Sample{}
	samplePuts.Add(1)
	samplePool.Put(s)
}
