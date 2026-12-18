package prom

// observe.go — collectors for the long-lived process facts an enterprise
// deployment scrapes. Each is opt-in: a deployment registers the ones whose
// component actually exists in its process (there is no fake zero series for a
// database that is not configured).

import (
	"context"
	"crypto"
	"errors"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// SignLatencyBuckets spans microseconds to seconds: local PEM signs in
// microseconds, a network KMS in tens of milliseconds, a slow HSM in seconds.
var SignLatencyBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// InstrumentSigner wraps s so every signing call is counted and timed into
// reg:
//
//	sift_kms_sign_seconds{backend,outcome}  histogram
//	sift_kms_sign_total{backend,outcome}    counter
//
// The wrapped signer exposes the same public key and key id. A nil signer or
// registry is returned unchanged.
func InstrumentSigner(backend string, s attest.Signer, reg *Registry) attest.Signer {
	if s == nil || reg == nil {
		return s
	}
	return &observedSigner{
		inner:   s,
		backend: backend,
		h: reg.Histogram("sift_kms_sign_seconds", "Signing latency of the configured key backend.",
			SignLatencyBuckets, "backend", "outcome"),
		c: reg.Counter("sift_kms_sign_total", "Signing operations by backend and outcome.", "backend", "outcome"),
	}
}

type observedSigner struct {
	inner   attest.Signer
	backend string
	h       *Histogram
	c       *Counter
}

func (o *observedSigner) record(start time.Time, err error) {
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	o.h.Observe(time.Since(start).Seconds(), o.backend, outcome)
	o.c.Inc(o.backend, outcome)
}

func (o *observedSigner) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	start := time.Now()
	sig, err := o.inner.Sign(ctx, digest)
	o.record(start, err)
	return sig, err
}

func (o *observedSigner) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	ms, ok := o.inner.(attest.MessageSigner)
	if !ok {
		return nil, errors.New("prom: wrapped signer cannot sign raw messages")
	}
	start := time.Now()
	sig, err := ms.SignMessage(ctx, msg)
	o.record(start, err)
	return sig, err
}

func (o *observedSigner) PublicKey() crypto.PublicKey { return o.inner.PublicKey() }
func (o *observedSigner) KeyID() string               { return o.inner.KeyID() }

// PoolStats is the subset of a database pool's statistics the collector reads
// (pgxpool.Stat satisfies it).
type PoolStats interface {
	TotalConns() int32
	IdleConns() int32
	AcquiredConns() int32
	MaxConns() int32
}

// RegisterPoolMetrics exposes database pool health as gauges:
//
//	sift_db_pool_total_conns
//	sift_db_pool_idle_conns
//	sift_db_pool_acquired_conns
//	sift_db_pool_max_conns
func RegisterPoolMetrics(reg *Registry, pool PoolStats) {
	if reg == nil || pool == nil {
		return
	}
	reg.GaugeFunc("sift_db_pool_total_conns", "Connections in the database pool.", func() float64 { return float64(pool.TotalConns()) })
	reg.GaugeFunc("sift_db_pool_idle_conns", "Idle connections in the database pool.", func() float64 { return float64(pool.IdleConns()) })
	reg.GaugeFunc("sift_db_pool_acquired_conns", "Acquired connections in the database pool.", func() float64 { return float64(pool.AcquiredConns()) })
	reg.GaugeFunc("sift_db_pool_max_conns", "Maximum connections of the database pool.", func() float64 { return float64(pool.MaxConns()) })
}

// RegisterSIEMQueueDepth exposes the number of events waiting for SIEM
// delivery.
func RegisterSIEMQueueDepth(reg *Registry, depth func() int) {
	if reg == nil || depth == nil {
		return
	}
	reg.GaugeFunc("sift_siem_queue_depth", "SIEM events waiting for delivery.", func() float64 { return float64(depth()) })
}

// RegisterActiveScans exposes the number of scans/load runs in flight.
func RegisterActiveScans(reg *Registry, active func() int64) {
	if reg == nil || active == nil {
		return
	}
	reg.GaugeFunc("sift_active_scans", "Scans or load runs currently in flight.", func() float64 { return float64(active()) })
}
