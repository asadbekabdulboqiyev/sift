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
	"net/http"
	"sync"
	"sync/atomic"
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

// Hot-path pool counters, exposed for the benchmark and for diagnostics.
var (
	headerGets atomic.Int64
	headerPuts atomic.Int64
	sampleGets atomic.Int64
	samplePuts atomic.Int64
)

// HotPathPoolStats is a snapshot of the header and sample pool counters.
type HotPathPoolStats struct {
	HeaderGets int64
	HeaderPuts int64
	SampleGets int64
	SamplePuts int64
}

// HotPathPools returns the current pool counters. Gets minus Puts is the
// number of objects currently borrowed.
func HotPathPools() HotPathPoolStats {
	return HotPathPoolStats{
		HeaderGets: headerGets.Load(),
		HeaderPuts: headerPuts.Load(),
		SampleGets: sampleGets.Load(),
		SamplePuts: samplePuts.Load(),
	}
}

// resetHotPathPools zeroes the counters (tests and benchmarks).
func resetHotPathPools() {
	headerGets.Store(0)
	headerPuts.Store(0)
	sampleGets.Store(0)
	samplePuts.Store(0)
}

// acquireRequestHeader borrows a cleared header map.
func acquireRequestHeader() http.Header {
	headerGets.Add(1)
	h := requestHeaderPool.Get().(http.Header)
	for k := range h {
		delete(h, k)
	}
	return h
}

// releaseRequestHeader clears h and returns it to the pool.
func releaseRequestHeader(h http.Header) {
	if h == nil {
		return
	}
	for k := range h {
		delete(h, k)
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
