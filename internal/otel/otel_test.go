package otel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func withInMemory(t *testing.T, cfg Config) (*Provider, *tracetest.InMemoryExporter) {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	p := newProvider(cfg, exp)
	t.Cleanup(func() {
		_ = p.Shutdown(context.Background())
		SetGlobal(nil)
	})
	return p, exp
}

func attr(s tracetest.SpanStub, key string) (string, bool) {
	for _, kv := range s.Attributes {
		if string(kv.Key) == key {
			return kv.Value.String(), true
		}
	}
	return "", false
}

// Tracing is a no-op until a provider is installed.
func TestStartSpanNoopWhenDisabled(t *testing.T) {
	SetGlobal(nil)
	ctx, sp := StartSpan(context.Background(), "x")
	if ctx == nil {
		t.Fatal("ctx must not be nil")
	}
	if sp.IsRecording() {
		t.Error("noop span should not be recording")
	}
	sp.SetString("k", "v")
	sp.SetInt("n", 1)
	sp.SetBool("b", true)
	sp.RecordError(errors.New("boom")) // must not panic
	sp.End()
	if Enabled() {
		t.Error("Enabled() should be false with no provider")
	}
}

func TestProviderRecordsSpanWithAttributes(t *testing.T) {
	p, exp := withInMemory(t, Config{ServiceName: "svc"})
	if !Enabled() {
		t.Fatal("Enabled() should be true after newProvider")
	}
	_, sp := p.Start(context.Background(), "iteration")
	sp.SetString("step", "login")
	sp.SetInt("status", 200)
	sp.SetBool("ok", true)
	if !sp.IsRecording() {
		t.Error("span should be recording")
	}
	if sp.TraceID() == "" || sp.SpanID() == "" {
		t.Error("span ids should be populated")
	}
	sp.End()

	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	if got := spans[0].Name; got != "iteration" {
		t.Errorf("span name = %q", got)
	}
	if v, ok := attr(spans[0], "step"); !ok || v != "login" {
		t.Errorf("step attr = %q ok=%v", v, ok)
	}
}

func TestMiddlewareRecordsStatusAndError(t *testing.T) {
	p, exp := withInMemory(t, Config{})
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("nope"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	if v, _ := attr(spans[0], "http.status_code"); v != "503" {
		t.Errorf("http.status_code = %q, want 503", v)
	}
	if v, _ := attr(spans[0], "http.method"); v != "GET" {
		t.Errorf("http.method = %q, want GET", v)
	}
}

func TestShutdownIdempotent(t *testing.T) {
	p, _ := withInMemory(t, Config{})
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("first shutdown: %v", err)
	}
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("second shutdown should be nil, got %v", err)
	}
}

func TestStartRequiresEndpoint(t *testing.T) {
	if _, err := Start(context.Background(), Config{Enabled: true}); err == nil {
		t.Error("Start without endpoint should fail")
	}
}

// TestStartExportsOverOTLPHTTP drives the real OTLP/HTTP exporter against a
// local collector stub: a span must leave the process as an HTTP POST to
// /v1/traces with a non-empty protobuf body. This is the end-to-end network
// path the CLI and dashboard use, not an in-memory shortcut.
func TestStartExportsOverOTLPHTTP(t *testing.T) {
	var (
		mu       sync.Mutex
		requests int
		lastBody int
		lastPath string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests++
		lastBody = len(b)
		lastPath = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx := context.Background()
	p, err := Start(ctx, Config{
		Enabled:     true,
		Endpoint:    strings.TrimPrefix(srv.URL, "http://"),
		Insecure:    true,
		ServiceName: "otlp-test",
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = p.Shutdown(context.Background())
		SetGlobal(nil)
	}()

	_, sp := p.Start(ctx, "network-span")
	sp.SetString("k", "v")
	sp.End()
	if err := p.ForceFlush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if requests == 0 {
		t.Fatal("exporter sent no OTLP request")
	}
	if lastPath != "/v1/traces" {
		t.Errorf("path = %q, want /v1/traces", lastPath)
	}
	if lastBody == 0 {
		t.Error("OTLP request body was empty")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("SIFT_OTEL_ENABLED", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example:4318/v1/traces")
	t.Setenv("OTEL_SERVICE_NAME", "my-svc")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")

	cfg := ConfigFromEnv()
	if !cfg.Enabled {
		t.Error("Enabled should be true")
	}
	if cfg.Endpoint != "collector.example:4318" {
		t.Errorf("endpoint = %q, want collector.example:4318", cfg.Endpoint)
	}
	if cfg.ServiceName != "my-svc" {
		t.Errorf("service = %q", cfg.ServiceName)
	}
	if cfg.SampleRatio != 0.25 {
		t.Errorf("sample ratio = %v, want 0.25", cfg.SampleRatio)
	}
}

func TestNilProviderSafe(t *testing.T) {
	var p *Provider
	ctx, sp := p.Start(context.Background(), "x")
	if ctx == nil || sp.IsRecording() {
		t.Error("nil provider must degrade to a no-op span")
	}
	if err := p.Shutdown(context.Background()); err != nil {
		t.Errorf("nil provider Shutdown = %v", err)
	}
	called := false
	h := p.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Error("nil provider middleware must pass through")
	}
	_ = time.Second
}

// The tracing wrapper must not hide the capabilities of the writer beneath it:
// streaming responses need Flusher, WebSocket upgrades need Hijacker, and
// http.ResponseController needs Unwrap.
func TestMiddlewarePreservesWriterCapabilities(t *testing.T) {
	p, _ := withInMemory(t, Config{})
	flushed := false
	under := &flushWriter{ResponseRecorder: httptest.NewRecorder(), onFlush: func() { flushed = true }}
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("wrapped writer lost http.Flusher")
		}
		w.(http.Flusher).Flush()
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			t.Error("wrapped writer lost Unwrap")
			return
		}
		if u.Unwrap() != under {
			t.Error("Unwrap did not return the underlying writer")
		}
	}))
	h.ServeHTTP(under, httptest.NewRequest(http.MethodGet, "/stream", nil))
	if !flushed {
		t.Error("Flush did not reach the underlying writer")
	}
}

// A recorder cannot hijack; the wrapper reports that as an error instead of
// panicking or silently succeeding.
func TestStatusRecorderHijackUnsupported(t *testing.T) {
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	if _, _, err := rec.Hijack(); err == nil {
		t.Fatal("Hijack on a non-hijackable writer should fail")
	}
}

// NewWithExporter and Tracer are the embedding seam: both must work without a
// network collector.
func TestNewWithExporterTracer(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	p := NewWithExporter(Config{ServiceName: "embed"}, exp)
	t.Cleanup(func() {
		_ = p.Shutdown(context.Background())
		SetGlobal(nil)
	})
	if p.Tracer() == nil {
		t.Fatal("Tracer() = nil")
	}
	_, sp := p.Start(context.Background(), "seam")
	if !sp.IsRecording() {
		t.Error("span from the seam should record")
	}
	sp.End()
	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if got := len(exp.GetSpans()); got != 1 {
		t.Errorf("got %d spans, want 1", got)
	}
}

func TestEnvBoolInvalidFallsBack(t *testing.T) {
	t.Setenv("SIFT_TEST_BOOL", "not-a-bool")
	if envBool("SIFT_TEST_BOOL", true) != true {
		t.Error("invalid value should return the default")
	}
	t.Setenv("SIFT_TEST_BOOL", "false")
	if envBool("SIFT_TEST_BOOL", true) != false {
		t.Error("valid value should win over the default")
	}
}

// A 2xx response must not be recorded as an error, and a handler that writes
// without an explicit WriteHeader is traced as 200.
func TestMiddlewareOKStatus(t *testing.T) {
	p, exp := withInMemory(t, Config{})
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ok", nil))
	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	if v, _ := attr(spans[0], "http.status_code"); v != "200" {
		t.Errorf("http.status_code = %q, want 200", v)
	}
	if len(spans[0].Events) != 0 {
		t.Errorf("2xx recorded %d events, want none", len(spans[0].Events))
	}
}

// flushWriter is an httptest recorder that also implements http.Flusher.
type flushWriter struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (f *flushWriter) Flush() { f.onFlush() }
