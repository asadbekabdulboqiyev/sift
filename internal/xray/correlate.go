// Package xray correlates kernel and host telemetry with the latency a load
// test observes. It is the deterministic half of the deep X-Ray: pure math,
// no sampling heuristics, so two runs over the same samples produce the same
// ranking and the same verdict.
package xray

import (
	"fmt"
	"math"
	"sort"
)

// MinSamples is the smallest series that can carry a correlation: below it the
// coefficient is noise, so the analysis reports nothing rather than a guess.
const MinSamples = 8

// Series is one named metric sampled alongside the latency series.
type Series struct {
	Name   string
	Values []float64
}

// Cause is one ranked candidate bottleneck.
type Cause struct {
	Metric   string  `json:"metric"`
	Pearson  float64 `json:"pearson"`
	Spearman float64 `json:"spearman"`
	Score    float64 `json:"score"` // the Spearman magnitude used for ranking
}

// Pearson is the linear correlation coefficient, 0 when either series has no
// variance or the lengths differ.
func Pearson(xs, ys []float64) float64 {
	n := len(xs)
	if n != len(ys) || n < 2 {
		return 0
	}
	var sx, sy float64
	for i := 0; i < n; i++ {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/float64(n), sy/float64(n)
	var num, dx, dy float64
	for i := 0; i < n; i++ {
		a, b := xs[i]-mx, ys[i]-my
		num += a * b
		dx += a * a
		dy += b * b
	}
	if dx == 0 || dy == 0 {
		return 0
	}
	return num / math.Sqrt(dx*dy)
}

// ranks replaces values with their average rank (1-based), so ties do not
// depend on input order.
func ranks(v []float64) []float64 {
	n := len(v)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return v[idx[a]] < v[idx[b]] })
	out := make([]float64, n)
	for i := 0; i < n; {
		j := i
		for j+1 < n && v[idx[j+1]] == v[idx[i]] {
			j++
		}
		avg := float64(i+j)/2 + 1
		for k := i; k <= j; k++ {
			out[idx[k]] = avg
		}
		i = j + 1
	}
	return out
}

// Spearman is Pearson over ranks: it catches monotonic relations (a queue that
// only ever grows) that the linear coefficient misses.
func Spearman(xs, ys []float64) float64 {
	if len(xs) != len(ys) || len(xs) < 2 {
		return 0
	}
	return Pearson(ranks(xs), ranks(ys))
}

// Correlate ranks the causes against the latency series. Only positive
// association counts (a bottleneck that grows as latency grows); ties break on
// the metric name so the order is deterministic.
func Correlate(latency []float64, causes []Series) []Cause {
	if len(latency) < MinSamples {
		return nil
	}
	out := make([]Cause, 0, len(causes))
	for _, s := range causes {
		if len(s.Values) != len(latency) || s.Name == "" {
			continue
		}
		sp := Spearman(latency, s.Values)
		if sp <= 0 {
			continue
		}
		out = append(out, Cause{Metric: s.Name, Pearson: Pearson(latency, s.Values), Spearman: sp, Score: sp})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Metric < out[j].Metric
	})
	return out
}

// VerdictThreshold is the score from which a cause is called a bottleneck.
const VerdictThreshold = 0.6

// Verdict turns the ranked causes into one deterministic sentence. p99 is in
// milliseconds, rps is the load at the spike.
func Verdict(causes []Cause, p99, rps float64) string {
	if len(causes) == 0 {
		return "No kernel or host metric correlates with the latency spikes; suspect the application or the target itself."
	}
	top := causes[0]
	if top.Score < VerdictThreshold {
		return fmt.Sprintf("Weak host correlation only (%s, Spearman r=%.2f); the evidence points at the application, not the host.", top.Metric, top.Spearman)
	}
	return fmt.Sprintf("Bottleneck identified: p99 spiked to %.0f ms at %.0f RPS with %s (Spearman r=%.2f, Pearson r=%.2f) - a host/kernel limit, not application code.", p99, rps, top.Metric, top.Spearman, top.Pearson)
}
