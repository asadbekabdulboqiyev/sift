package prom

// registry.go — a small process-level Prometheus registry.
//
// internal/metrics renders per-run telemetry; this registry is for the
// long-lived process facts a bank SOC scrapes: KMS signing latency, SIEM queue
// depth, database pool health and active scans. It is dependency-free and
// deterministic: families are emitted sorted by name, series sorted by label
// values, histograms as cumulative buckets, so the same state always renders
// byte-for-byte the same text.

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Registry holds metric families. It is safe for concurrent use.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
}

// family is one metric name with its label names and series.
type family struct {
	name       string
	help       string
	typ        string // counter | gauge | histogram
	labelNames []string
	buckets    []float64 // histogram upper bounds
	series     map[string]*series
}

// series is one label-value combination.
type series struct {
	labels  []string
	value   float64
	valueFn func() float64 // gauge func
	buckets []uint64
	sum     float64
	count   uint64
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{families: make(map[string]*family)}
}

// validMetricName reports whether s is a Prometheus metric name.
func validMetricName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// register returns the family, creating it or checking that the shape matches.
func (r *Registry) register(name, help, typ string, buckets []float64, labelNames []string) *family {
	if !validMetricName(name) {
		panic(fmt.Sprintf("prom: invalid metric name %q", name))
	}
	for _, l := range labelNames {
		if !validMetricName(l) {
			panic(fmt.Sprintf("prom: invalid label name %q", l))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.families[name]; ok {
		if f.typ != typ || strings.Join(f.labelNames, ",") != strings.Join(labelNames, ",") {
			panic(fmt.Sprintf("prom: metric %q re-registered with a different shape", name))
		}
		return f
	}
	f := &family{name: name, help: help, typ: typ, labelNames: labelNames, buckets: buckets, series: map[string]*series{}}
	r.families[name] = f
	return f
}

// metric is a handle to one family.
type metric struct {
	mu  *sync.Mutex
	fam *family
}

func (m *metric) seriesFor(labels []string) (*series, error) {
	if len(labels) != len(m.fam.labelNames) {
		return nil, fmt.Errorf("prom: metric %q wants %d labels, got %d", m.fam.name, len(m.fam.labelNames), len(labels))
	}
	key := strings.Join(labels, "\x00")
	s, ok := m.fam.series[key]
	if !ok {
		s = &series{labels: append([]string(nil), labels...)}
		if m.fam.typ == "histogram" {
			s.buckets = make([]uint64, len(m.fam.buckets))
		}
		m.fam.series[key] = s
	}
	return s, nil
}

// Counter is a monotonically increasing metric.
type Counter struct{ metric }

// Inc adds one.
func (c *Counter) Inc(labels ...string) { c.Add(1, labels...) }

// Add adds v.
func (c *Counter) Add(v float64, labels ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.seriesFor(labels)
	if err != nil {
		panic(err)
	}
	s.value += v
}

// Gauge is a metric that can go up and down.
type Gauge struct{ metric }

// Set stores v.
func (g *Gauge) Set(v float64, labels ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, err := g.seriesFor(labels)
	if err != nil {
		panic(err)
	}
	s.value = v
}

// Add adds v (negative values subtract).
func (g *Gauge) Add(v float64, labels ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, err := g.seriesFor(labels)
	if err != nil {
		panic(err)
	}
	s.value += v
}

// Histogram samples observations into cumulative buckets.
type Histogram struct{ metric }

// Observe records v.
func (h *Histogram) Observe(v float64, labels ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, err := h.seriesFor(labels)
	if err != nil {
		panic(err)
	}
	for i, ub := range h.fam.buckets {
		if v <= ub {
			s.buckets[i]++
		}
	}
	s.sum += v
	s.count++
}

// Counter registers (or returns) a counter family.
func (r *Registry) Counter(name, help string, labelNames ...string) *Counter {
	return &Counter{metric{mu: &r.mu, fam: r.register(name, help, "counter", nil, labelNames)}}
}

// Gauge registers (or returns) a gauge family.
func (r *Registry) Gauge(name, help string, labelNames ...string) *Gauge {
	return &Gauge{metric{mu: &r.mu, fam: r.register(name, help, "gauge", nil, labelNames)}}
}

// Histogram registers (or returns) a histogram family.
func (r *Registry) Histogram(name, help string, buckets []float64, labelNames ...string) *Histogram {
	bs := append([]float64(nil), buckets...)
	sort.Float64s(bs)
	return &Histogram{metric{mu: &r.mu, fam: r.register(name, help, "histogram", bs, labelNames)}}
}

// GaugeFunc registers a gauge whose value is computed at scrape time.
func (r *Registry) GaugeFunc(name, help string, fn func() float64) {
	if fn == nil {
		return
	}
	f := r.register(name, help, "gauge", nil, nil)
	r.mu.Lock()
	f.series[""] = &series{valueFn: fn}
	r.mu.Unlock()
}

// labelEscape escapes a label value for the text exposition format.
func labelEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// formatValue renders a float the way Prometheus parsers expect.
func formatValue(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Render returns the text exposition (version 0.0.4) of the registry.
func (r *Registry) Render() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		f := r.families[name]
		if len(f.series) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n", f.name, f.help)
		fmt.Fprintf(&b, "# TYPE %s %s\n", f.name, f.typ)
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := f.series[k]
			labelStr := func(extra ...string) string {
				pairs := make([]string, 0, len(s.labels)+len(extra)/2)
				for i, l := range s.labels {
					pairs = append(pairs, f.labelNames[i]+`="`+labelEscape(l)+`"`)
				}
				for i := 0; i+1 < len(extra); i += 2 {
					pairs = append(pairs, extra[i]+`="`+labelEscape(extra[i+1])+`"`)
				}
				if len(pairs) == 0 {
					return ""
				}
				return "{" + strings.Join(pairs, ",") + "}"
			}
			switch f.typ {
			case "histogram":
				for i, ub := range f.buckets {
					fmt.Fprintf(&b, "%s_bucket%s %s\n", f.name, labelStr("le", formatValue(ub)), formatValue(float64(s.buckets[i])))
				}
				fmt.Fprintf(&b, "%s_bucket%s %s\n", f.name, labelStr("le", "+Inf"), formatValue(float64(s.count)))
				fmt.Fprintf(&b, "%s_sum%s %s\n", f.name, labelStr(), formatValue(s.sum))
				fmt.Fprintf(&b, "%s_count%s %d\n", f.name, labelStr(), s.count)
			default:
				v := s.value
				if s.valueFn != nil {
					v = s.valueFn()
				}
				fmt.Fprintf(&b, "%s%s %s\n", f.name, labelStr(), formatValue(v))
			}
		}
	}
	return b.String()
}

// Handler serves the registry in the Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.Render()))
	})
}

// Combine merges several metric handlers into one response. Each handler runs
// into its own buffer first, so a handler that sets headers or fails cannot
// corrupt the others' output.
func Combine(handlers ...http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b strings.Builder
		for _, h := range handlers {
			rec := &bufferedResponse{}
			h.ServeHTTP(rec, req)
			b.WriteString(rec.body.String())
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	})
}

// bufferedResponse captures a handler's body.
type bufferedResponse struct {
	header http.Header
	body   strings.Builder
	status int
}

func (b *bufferedResponse) Header() http.Header {
	if b.header == nil {
		b.header = http.Header{}
	}
	return b.header
}

func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }

func (b *bufferedResponse) WriteHeader(status int) { b.status = status }
