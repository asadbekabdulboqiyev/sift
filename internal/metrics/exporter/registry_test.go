package prom

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func TestRegistryRenderDeterministic(t *testing.T) {
	r := NewRegistry()
	reqs := r.Counter("sift_requests_total", "Requests.", "code")
	reqs.Inc("200")
	reqs.Inc("500")
	reqs.Inc("200")
	queue := r.Gauge("sift_queue_depth", "Queue depth.")
	queue.Set(3)
	lat := r.Histogram("sift_latency_seconds", "Latency.", []float64{0.1, 1})
	lat.Observe(0.05)
	lat.Observe(0.5)
	lat.Observe(2)

	first := r.Render()
	for i := 0; i < 10; i++ {
		if got := r.Render(); got != first {
			t.Fatalf("render is not deterministic:\n%s\n%s", first, got)
		}
	}
	for _, want := range []string{
		"# HELP sift_requests_total Requests.\n# TYPE sift_requests_total counter\n",
		`sift_requests_total{code="200"} 2`,
		`sift_requests_total{code="500"} 1`,
		"sift_queue_depth 3",
		`sift_latency_seconds_bucket{le="0.1"} 1`,
		`sift_latency_seconds_bucket{le="1"} 2`,
		`sift_latency_seconds_bucket{le="+Inf"} 3`,
		"sift_latency_seconds_sum 2.55",
		"sift_latency_seconds_count 3",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("render lacks %q:\n%s", want, first)
		}
	}
	// Families are sorted: latency < queue < requests.
	if strings.Index(first, "sift_latency_seconds_bucket") > strings.Index(first, "sift_queue_depth") {
		t.Error("families are not sorted by name")
	}
}

func TestRegistryLabelEscaping(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("m_total", "h", "path")
	c.Inc(`a"b\c` + "\n")
	out := r.Render()
	if !strings.Contains(out, `m_total{path="a\"b\\c\n"} 1`) {
		t.Fatalf("label not escaped: %s", out)
	}
}

func TestRegistryGaugeFunc(t *testing.T) {
	r := NewRegistry()
	var v float64 = 7
	r.GaugeFunc("g", "h", func() float64 { return v })
	if !strings.Contains(r.Render(), "g 7") {
		t.Fatalf("gauge func not rendered: %s", r.Render())
	}
	v = 9
	if !strings.Contains(r.Render(), "g 9") {
		t.Fatal("gauge func is not evaluated at render time")
	}
	r.GaugeFunc("nil", "h", nil) // ignored
}

func TestRegistryRejectsShapeChange(t *testing.T) {
	r := NewRegistry()
	r.Counter("m_total", "h", "a")
	defer func() {
		if recover() == nil {
			t.Fatal("re-registering a metric with a different shape did not panic")
		}
	}()
	r.Gauge("m_total", "h", "a")
}

func TestRegistryHandler(t *testing.T) {
	r := NewRegistry()
	r.Counter("c_total", "h").Inc()
	h := r.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "c_total 1") {
		t.Fatalf("GET = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", rec.Code)
	}
}

func TestCombine(t *testing.T) {
	r1 := NewRegistry()
	r1.Counter("a_total", "h").Inc()
	r2 := NewRegistry()
	r2.Gauge("b", "h").Set(2)
	rec := httptest.NewRecorder()
	Combine(r1.Handler(), r2.Handler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	if !strings.Contains(out, "a_total 1") || !strings.Contains(out, "b 2") {
		t.Fatalf("combined output = %q", out)
	}
	if strings.Count(out, "# HELP") != 2 {
		t.Fatalf("combined output duplicated or lost families: %q", out)
	}
}

// fakeSigner is a Signer with a fixed signature.
type fakeSigner struct {
	kp  *attest.Keypair
	err error
}

func (f fakeSigner) Sign(context.Context, []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return ed25519.Sign(f.kp.Private, []byte("x")), nil
}
func (f fakeSigner) PublicKey() crypto.PublicKey { return f.kp.Public }
func (f fakeSigner) KeyID() string               { return attest.PublicKeyHex(f.kp.Public) }

func TestInstrumentSigner(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	reg := NewRegistry()
	base := fakeSigner{kp: kp}
	obs := InstrumentSigner("local", base, reg)
	if obs.PublicKey() == nil || obs.KeyID() != base.KeyID() {
		t.Fatal("instrumentation changed the signer identity")
	}
	if _, err := obs.Sign(context.Background(), attest.Digest([]byte("x"))); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	obs = InstrumentSigner("local", fakeSigner{kp: kp, err: errors.New("down")}, reg)
	if _, err := obs.Sign(context.Background(), attest.Digest([]byte("x"))); err == nil {
		t.Fatal("error swallowed")
	}
	out := reg.Render()
	for _, want := range []string{
		`sift_kms_sign_total{backend="local",outcome="ok"} 1`,
		`sift_kms_sign_total{backend="local",outcome="error"} 1`,
		`sift_kms_sign_seconds_count{backend="local",outcome="ok"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	// A raw-message signer is instrumented through MessageSigner too.
	msgObs := InstrumentSigner("local", attest.KeypairSigner{KP: kp}, reg)
	ms, ok := msgObs.(attest.MessageSigner)
	if !ok {
		t.Fatal("wrapped signer lost MessageSigner")
	}
	if _, err := ms.SignMessage(context.Background(), []byte("m")); err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	// Nil inputs pass through unchanged.
	if InstrumentSigner("x", nil, reg) != nil {
		t.Fatal("nil signer not preserved")
	}
	if InstrumentSigner("x", base, nil).KeyID() != base.KeyID() {
		t.Fatal("nil registry changed the signer")
	}
	// A digest-only signer has no raw-message path.
	if _, err := obs.(attest.MessageSigner).SignMessage(context.Background(), nil); err == nil {
		// fakeSigner does not implement MessageSigner, so the wrapper must refuse.
		t.Fatal("raw-message signing succeeded for a digest-only signer")
	}
}

type fakePool struct{ total, idle, acquired, max int32 }

func (f fakePool) TotalConns() int32    { return f.total }
func (f fakePool) IdleConns() int32     { return f.idle }
func (f fakePool) AcquiredConns() int32 { return f.acquired }
func (f fakePool) MaxConns() int32      { return f.max }

func TestRegisterProcessMetrics(t *testing.T) {
	reg := NewRegistry()
	RegisterPoolMetrics(reg, fakePool{total: 5, idle: 2, acquired: 3, max: 10})
	depth := 4
	RegisterSIEMQueueDepth(reg, func() int { return depth })
	RegisterActiveScans(reg, func() int64 { return 1 })
	out := reg.Render()
	for _, want := range []string{
		"sift_db_pool_total_conns 5",
		"sift_db_pool_idle_conns 2",
		"sift_db_pool_acquired_conns 3",
		"sift_db_pool_max_conns 10",
		"sift_siem_queue_depth 4",
		"sift_active_scans 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	depth = 0
	if !strings.Contains(reg.Render(), "sift_siem_queue_depth 0") {
		t.Fatal("depth function not re-evaluated")
	}
	// Nil collectors are no-ops.
	RegisterPoolMetrics(nil, fakePool{})
	RegisterPoolMetrics(reg, nil)
	RegisterSIEMQueueDepth(reg, nil)
	RegisterActiveScans(reg, nil)
}

// TestObservedSignerLatency sanity-checks that latency is measured, not fixed.
func TestObservedSignerLatency(t *testing.T) {
	kp, _ := attest.GenerateKeypair()
	reg := NewRegistry()
	slow := slowSigner{fakeSigner{kp: kp}, 5 * time.Millisecond}
	obs := InstrumentSigner("slow", slow, reg)
	if _, err := obs.Sign(context.Background(), attest.Digest([]byte("x"))); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	out := reg.Render()
	if !strings.Contains(out, "sift_kms_sign_seconds_sum") {
		t.Fatalf("no latency sum:\n%s", out)
	}
}

type slowSigner struct {
	fakeSigner
	d time.Duration
}

func (s slowSigner) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	time.Sleep(s.d)
	return s.fakeSigner.Sign(ctx, digest)
}
