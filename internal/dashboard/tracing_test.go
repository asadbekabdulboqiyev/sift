package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/asadbekabdulboqiyev/sift/internal/otel"
)

func loopbackRequest(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "127.0.0.1:8888"
	return withLocalAddr(r, "127.0.0.1:8888")
}

// TestTracingMiddlewareCoversAppRoutesOnly pins the wiring: app/API traffic is
// traced, operations endpoints are not (health probes must not flood traces).
func TestTracingMiddlewareCoversAppRoutesOnly(t *testing.T) {
	s := NewServer()
	var calls int
	s.SetTracingMiddleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			next.ServeHTTP(w, r)
		})
	})

	for _, target := range []string{"/healthz", "/readyz", "/metrics"} {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, loopbackRequest(http.MethodGet, target))
	}
	if calls != 0 {
		t.Fatalf("tracing middleware ran %d times for operations endpoints, want 0", calls)
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, loopbackRequest(http.MethodGet, "/api/version"))
	if rec.Code != http.StatusOK {
		t.Fatalf("api/version = %d", rec.Code)
	}
	if calls != 1 {
		t.Fatalf("tracing middleware ran %d times for an API request, want 1", calls)
	}
}

// TestTracingMiddlewareRecordsSpan proves the real OpenTelemetry middleware
// exports a span for a dashboard request, with method, target and status.
func TestTracingMiddlewareRecordsSpan(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	p := otel.NewWithExporter(otel.Config{ServiceName: "dashboard-test"}, exp)
	defer func() {
		_ = p.Shutdown(context.Background())
		otel.SetGlobal(nil)
	}()

	s := NewServer()
	s.SetTracingMiddleware(p.Middleware)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, loopbackRequest(http.MethodGet, "/api/version"))
	if rec.Code != http.StatusOK {
		t.Fatalf("api/version = %d", rec.Code)
	}
	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}
	attrs := map[string]string{}
	for _, kv := range spans[0].Attributes {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if spans[0].Name != "GET /api/version" {
		t.Errorf("span name = %q", spans[0].Name)
	}
	if attrs["http.method"] != "GET" || attrs["http.target"] != "/api/version" {
		t.Errorf("attrs = %v", attrs)
	}
	if attrs["http.status_code"] != "200" {
		t.Errorf("status attr = %q", attrs["http.status_code"])
	}
}
