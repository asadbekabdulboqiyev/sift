package xray

// deep.go - the bridge from kernel counters to the correlation engine.
//
// The load test already records a per-second p99 (the report timeline). The
// collector records the kernel counters at the same cadence. AnalyzeDeep
// pairs them by second, ranks the metrics against latency with Correlate and
// renders the deterministic verdict - the same math for every run, so two
// identical runs produce the same sentence.

import "fmt"

// DeepInput is the per-second material of one run.
type DeepInput struct {
	Latency  []float64 // p99 per second (ms)
	Deltas   []ProcDelta
	Platform string
}

// MetricTotal is one metric's per-second series summarised.
type MetricTotal struct {
	Name  string  `json:"name"`
	Total float64 `json:"total"`
	Peak  float64 `json:"peak"`
}

// DeepVerdict is the report block the CLI and the dashboard render.
type DeepVerdict struct {
	Available bool          `json:"available"`
	Platform  string        `json:"platform"`
	Samples   int           `json:"samples"`
	Verdict   string        `json:"verdict"`
	Causes    []Cause       `json:"causes,omitempty"`
	Metrics   []MetricTotal `json:"metrics,omitempty"`
	Note      string        `json:"note,omitempty"`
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
	v := DeepVerdict{Platform: platform}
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
	return v
}
