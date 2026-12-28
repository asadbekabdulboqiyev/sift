package xray

// deep.go - the bridge from kernel counters to the correlation engine.
//
// The load test already records a per-second p99 (the report timeline). The
// collector records the kernel counters at the same cadence. AnalyzeDeep
// pairs them by second, ranks the metrics against latency with Correlate and
// renders the deterministic verdict - the same math for every run, so two
// identical runs produce the same sentence.

import (
	"fmt"
	"sort"
)

// DeepInput is the per-second material of one run.
type DeepInput struct {
	Latency  []float64 // p99 per second (ms)
	Deltas   []ProcDelta
	Platform string
	// ProbeEvents are the decoded eBPF records (empty in a fallback build).
	ProbeEvents []ProbeEvent
	// Sensor is the kernel sensor's state.
	Sensor ProbeStatus
}

// MetricTotal is one metric's per-second series summarised.
type MetricTotal struct {
	Name  string  `json:"name"`
	Total float64 `json:"total"`
	Peak  float64 `json:"peak"`
}

// Attribution is one (PID, process, downstream port, probe) group: the exact
// process and peer a kernel bottleneck belongs to.
type Attribution struct {
	PID            uint32    `json:"pid"`
	Comm           string    `json:"comm,omitempty"`
	Port           uint16    `json:"port,omitempty"`
	Service        string    `json:"service,omitempty"`
	Kind           ProbeKind `json:"kind"`
	Events         int       `json:"events"`
	TotalLatencyNS uint64    `json:"total_latency_ns,omitempty"`
	MaxLatencyNS   uint64    `json:"max_latency_ns,omitempty"`
}

// DeepVerdict is the report block the CLI and the dashboard render.
type DeepVerdict struct {
	Available    bool          `json:"available"`
	Platform     string        `json:"platform"`
	Samples      int           `json:"samples"`
	Verdict      string        `json:"verdict"`
	Causes       []Cause       `json:"causes,omitempty"`
	Metrics      []MetricTotal `json:"metrics,omitempty"`
	Sensor       string        `json:"sensor"`
	SensorReason string        `json:"sensor_reason,omitempty"`
	Attribution  []Attribution `json:"attribution,omitempty"`
	IAST         []IASTAlert   `json:"iast,omitempty"`
	Note         string        `json:"note,omitempty"`
}

// Attribute groups probe events by (PID, process, port, kind), heaviest first.
// Ties break on the aggregated latency and then the PID, so the order is stable.
func Attribute(events []ProbeEvent) []Attribution {
	type key struct {
		pid  uint32
		port uint16
		kind ProbeKind
	}
	groups := map[key]*Attribution{}
	for _, ev := range events {
		k := key{ev.PID, ev.Port, ev.Kind}
		g := groups[k]
		if g == nil {
			g = &Attribution{PID: ev.PID, Comm: ev.Comm, Port: ev.Port, Service: PortService(ev.Port), Kind: ev.Kind}
			groups[k] = g
		}
		g.Events++
		g.TotalLatencyNS += ev.LatencyNS
		if ev.LatencyNS > g.MaxLatencyNS {
			g.MaxLatencyNS = ev.LatencyNS
		}
	}
	out := make([]Attribution, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Events != out[j].Events {
			return out[i].Events > out[j].Events
		}
		if out[i].TotalLatencyNS != out[j].TotalLatencyNS {
			return out[i].TotalLatencyNS > out[j].TotalLatencyNS
		}
		return out[i].PID < out[j].PID
	})
	const maxAttribution = 8
	if len(out) > maxAttribution {
		out = out[:maxAttribution]
	}
	return out
}

// metricSeries extracts the named metric from each delta in a fixed order.
var metricSeries = []struct {
	Name string
	Of   func(ProcDelta) float64
}{
	{"tcp_retrans_segs", func(d ProcDelta) float64 { return float64(d.TCPRetransSegs) }},
	{"listen_overflows", func(d ProcDelta) float64 { return float64(d.ListenOverflows) }},
	{"listen_drops", func(d ProcDelta) float64 { return float64(d.ListenDrops) }},
	{"iowait_jiffies", func(d ProcDelta) float64 { return float64(d.IOWaitJiffies) }},
	{"context_switches", func(d ProcDelta) float64 { return float64(d.ContextSwitches) }},
	{"open_fds", func(d ProcDelta) float64 { return float64(d.OpenFDs) }},
	{"fd_used_pct", func(d ProcDelta) float64 { return d.FDUsedPct }},
}

// AnalyzeDeep correlates the latency timeline with the collected deltas.
// p99 is the run's peak p99 (ms) and rps the rate at that point, used only to
// phrase the verdict.
func AnalyzeDeep(in DeepInput, p99, rps float64) DeepVerdict {
	platform := in.Platform
	if platform == "" {
		platform = PlatformName()
	}
	v := DeepVerdict{Platform: platform, Sensor: in.Sensor.Label()}
	if in.Sensor.Sensor == "" {
		v.Sensor = ProbeStatus{}.Label()
		v.SensorReason = "no kernel sensor is available in this build"
	} else {
		v.SensorReason = in.Sensor.Reason
	}
	v.Attribution = Attribute(in.ProbeEvents)
	v.IAST = IASTAlerts(in.ProbeEvents)
	pairs := len(in.Latency)
	if len(in.Deltas) < pairs {
		pairs = len(in.Deltas)
	}
	v.Samples = pairs
	if pairs < MinSamples {
		v.Note = fmt.Sprintf("deep X-Ray needs at least %d paired 1-second samples, got %d", MinSamples, pairs)
		if platform != "linux" {
			v.Note += " (kernel counters are only available on Linux)"
		}
		v.Verdict = "Host/kernel evidence is unavailable for this run; the latency data stands on its own."
		return v
	}
	latency := in.Latency[:pairs]
	var series []Series
	for _, m := range metricSeries {
		values := make([]float64, pairs)
		var total, peak float64
		nonZero := false
		for i := 0; i < pairs; i++ {
			values[i] = m.Of(in.Deltas[i])
			total += values[i]
			if values[i] > peak {
				peak = values[i]
			}
			if values[i] != 0 {
				nonZero = true
			}
		}
		// A constant-zero metric carries no information and would only add
		// noise to the ranking.
		if !nonZero {
			continue
		}
		series = append(series, Series{Name: m.Name, Values: values})
		v.Metrics = append(v.Metrics, MetricTotal{Name: m.Name, Total: total, Peak: peak})
	}
	v.Available = true
	v.Causes = Correlate(latency, series)
	v.Verdict = Verdict(v.Causes, p99, rps)
	// Kernel attribution upgrades the sentence with the exact process and
	// downstream service the evidence points at.
	if len(v.Attribution) > 0 {
		top := v.Attribution[0]
		peer := ""
		if top.Port != 0 {
			peer = fmt.Sprintf(" port %d", top.Port)
			if top.Service != "" {
				peer += " (" + top.Service + ")"
			}
		}
		v.Verdict += fmt.Sprintf(" Kernel evidence: %s on PID %d (%s)%s, %d event(s), max %.1f ms.",
			top.Kind, top.PID, top.Comm, peer, top.Events, float64(top.MaxLatencyNS)/1e6)
	}
	if len(v.IAST) > 0 {
		v.Verdict += fmt.Sprintf(" IAST: %d runtime exploit signal(s); top: %s (%s).",
			len(v.IAST), v.IAST[0].Why, v.IAST[0].Path)
	}
	return v
}
