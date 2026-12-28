package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/otel"
)

// TestRunEmitsTracingSpans proves the engine actually reports its work to the
// tracing pipeline: a real run against an HTTP server must produce run,
// iteration and step spans carrying the expected attributes. It uses the
// in-memory exporter through the same Provider the CLI installs.
func TestRunEmitsTracingSpans(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	exp := tracetest.NewInMemoryExporter()
	p := otel.NewWithExporter(otel.Config{ServiceName: "engine-test"}, exp)
	defer func() {
		_ = p.Shutdown(context.Background())
		otel.SetGlobal(nil)
	}()

	sc := &config.Scenario{
		Name: "otel",
		Profile: config.Profile{
			Type:     config.ProfileSteady,
			Users:    2,
			Duration: 1,
			Timeout:  3,
		},
		Steps: []config.Step{{Name: "ping", Method: "GET", URL: srv.URL}},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_, runErr := eng.Run(ctx, RunOptions{Quiet: true})
	cancel()
	if runErr != nil {
		t.Fatalf("run: %v", runErr)
	}
	if err := p.ForceFlush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	spans := exp.GetSpans()
	count := map[string]int{}
	for _, s := range spans {
		count[s.Name]++
	}
	for _, want := range []string{"engine.run", "engine.iteration", "engine.step"} {
		if count[want] == 0 {
			t.Errorf("no %q span exported (got %v)", want, count)
		}
	}
	if count["engine.iteration"] < 2 {
		t.Errorf("iteration spans = %d, want >= 2 (one per user)", count["engine.iteration"])
	}

	// The step span must describe the request it wrapped.
	var step *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "engine.step" {
			step = &spans[i]
			break
		}
	}
	if step == nil {
		t.Fatal("no engine.step span")
	}
	attrs := map[string]string{}
	for _, kv := range step.Attributes {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if attrs["step.name"] != "ping" {
		t.Errorf("step.name = %q", attrs["step.name"])
	}
	if attrs["http.status_code"] != "200" {
		t.Errorf("http.status_code = %q", attrs["http.status_code"])
	}
	if attrs["url"] != srv.URL {
		t.Errorf("url = %q, want %q", attrs["url"], srv.URL)
	}

	// A run span with the target recorded.
	var runSpan *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "engine.run" {
			runSpan = &spans[i]
			break
		}
	}
	if runSpan == nil {
		t.Fatal("no engine.run span")
	}
	runAttrs := map[string]string{}
	for _, kv := range runSpan.Attributes {
		runAttrs[string(kv.Key)] = kv.Value.String()
	}
	if runAttrs["engine.target"] != srv.URL {
		t.Errorf("engine.target = %q, want %q", runAttrs["engine.target"], srv.URL)
	}
}
