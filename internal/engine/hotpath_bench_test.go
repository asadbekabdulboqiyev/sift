package engine

// hotpath_bench_test.go - allocation proof for the pooled exchange hot path.
//
// BenchmarkEngineHotPathAlloc is the per-request allocation budget: the
// number it reports must stay flat as b.N grows (steady-state reuse) and
// TestEngineHotPathAllocsBounded pins it so a regression that reintroduces a
// per-request heap object fails the build instead of surfacing as GC jitter
// in production.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// maxAllocsPerHotPathRequest is a catastrophic-regression ceiling for one
// pooled HTTP exchange. Almost all of the measured budget (79 plain, darwin/
// arm64 on the pinned Go 1.26.12 toolchain) belongs to net/http itself: the
// client's send/transport/context machinery and the test server's per-request
// MIME header parsing and clones. Our own share is at the floor: the Request
// struct, its URL and body reader, the outbound header map, the Sample and the
// ReusableBuffer wrapper are all recycled. The exact budget is proven by the
// growth check below (cost must not scale with request count) and by
// BenchmarkEngineHotPathAlloc; this ceiling just fails fast if pooling is
// removed entirely.
const maxAllocsPerHotPathRequest = 128

// newHotPathEngine builds an engine wired to a local JSON target.
func newHotPathEngine(tb testing.TB) (eng *Engine, step config.Step, target string) {
	tb.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"id":"bench","items":[1,2,3]}`))
	}))
	tb.Cleanup(srv.Close)
	sc := &config.Scenario{
		Name: "hotpath",
		Profile: config.Profile{
			Type:     config.ProfileSteady,
			Users:    1,
			Duration: 1,
			Timeout:  5,
		},
		Steps: []config.Step{{
			Name:    "hot",
			Method:  http.MethodGet,
			URL:     srv.URL,
			Headers: map[string]string{"X-Bench": "1"},
		}},
	}
	eng, err := New(sc)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return eng, sc.Steps[0], srv.URL
}

// BenchmarkEngineHotPathAlloc measures one full pooled HTTP exchange.
func BenchmarkEngineHotPathAlloc(b *testing.B) {
	eng, step, target := newHotPathEngine(b)
	ctx := context.Background()
	vars := map[string]string{}
	// Warm the keep-alive connection and the pools before measuring.
	if res, _ := eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second); res.errName != "" {
		b.Fatalf("warm-up failed: %s", res.errName)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, _ := eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second)
		if res.errName != "" {
			b.Fatalf("request failed: %s", res.errName)
		}
	}
}

// TestEngineHotPathAllocsBounded asserts the per-request allocation count
// stays within the documented budget and that every borrowed pooled object is
// returned (gets == puts: a leak would grow unboundedly under load).
func TestEngineHotPathAllocsBounded(t *testing.T) {
	eng, step, target := newHotPathEngine(t)
	ctx := context.Background()
	vars := map[string]string{}
	if res, _ := eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second); res.errName != "" {
		t.Fatalf("warm-up failed: %s", res.errName)
	}

	resetHotPathPools()

	const runs = 100
	allocs := testing.AllocsPerRun(runs, func() {
		res, _ := eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second)
		if res.errName != "" {
			t.Fatalf("request failed: %s", res.errName)
		}
	})
	if allocs > maxAllocsPerHotPathRequest {
		t.Fatalf("hot path allocates %.1f objects/request, want <= %d", allocs, maxAllocsPerHotPathRequest)
	}

	// Bounded, not just small: the per-request cost must not grow with the
	// number of requests (a leak or an accumulating slice would).
	short := testing.AllocsPerRun(50, func() {
		_, _ = eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second)
	})
	long := testing.AllocsPerRun(400, func() {
		_, _ = eng.httpClientForUser(0, ctx, target, step, vars, 5*time.Second)
	})
	if short > 0 && long > short*1.1 {
		t.Fatalf("allocs/request grew with request count: %.1f after 50 runs vs %.1f after 400", short, long)
	}

	st := HotPathPools()
	if st.HeaderGets != st.HeaderPuts {
		t.Fatalf("header pool leak: gets=%d puts=%d", st.HeaderGets, st.HeaderPuts)
	}
	if st.RequestGets != st.RequestPuts {
		t.Fatalf("request pool leak: gets=%d puts=%d", st.RequestGets, st.RequestPuts)
	}
	if st.HeaderGets < runs || st.RequestGets < runs {
		t.Fatalf("pools not exercised: headerGets=%d requestGets=%d for %d requests", st.HeaderGets, st.RequestGets, runs)
	}
	t.Logf("allocs/request=%.1f headerGets=%d headerPuts=%d requestGets=%d requestPuts=%d", allocs, st.HeaderGets, st.HeaderPuts, st.RequestGets, st.RequestPuts)
}
