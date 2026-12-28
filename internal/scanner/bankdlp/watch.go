package bankdlp

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// watchMaxEvidence caps how many masked findings a Watch keeps. A leaking
// target can return the same value in thousands of sampled responses; the
// counts stay exact while the retained evidence stays bounded.
const watchMaxEvidence = 50

// Watch accumulates redacted evidence from sampled response bodies. It is
// the safe way to run DLP on a load path: Inspect only stores masked forms
// and kinds, never the raw value, and it is safe for concurrent use.
type Watch struct {
	inspected atomic.Uint64
	hits      atomic.Uint64

	mu       sync.Mutex
	byKind   map[Kind]int
	findings []finding
}

type finding struct {
	kind   Kind
	masked string
	refs   string
}

// Inspect scans one bounded response sample. Clean samples allocate nothing
// beyond what Scan itself does; leaking samples keep only masked evidence.
func (w *Watch) Inspect(sample []byte) {
	w.inspected.Add(1)
	rep := Scan(sample)
	if rep.Empty() {
		return
	}
	w.hits.Add(1)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.byKind == nil {
		w.byKind = map[Kind]int{}
	}
	for _, m := range rep.Matches {
		w.byKind[m.Kind]++
		if len(w.findings) >= watchMaxEvidence {
			continue
		}
		masked := m.Masked
		if masked == "" {
			masked = m.Redacted
		}
		w.findings = append(w.findings, finding{
			kind:   m.Kind,
			masked: masked,
			refs:   strings.Join(m.Compliance, ", "),
		})
	}
}

// HasLeaks reports whether any sampled response carried cardholder/PII data.
func (w *Watch) HasLeaks() bool { return w.hits.Load() > 0 }

// Samples is how many responses were inspected.
func (w *Watch) Samples() uint64 { return w.inspected.Load() }

// Summary is a one-line, redacted description: kinds and counts only.
func (w *Watch) Summary() string {
	if !w.HasLeaks() {
		return "no cardholder/PII data"
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	kinds := make([]Kind, 0, len(w.byKind))
	for k := range w.byKind {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, string(k)+" x"+strconv.Itoa(w.byKind[k]))
	}
	return strings.Join(parts, ", ") + " in " + strconv.FormatUint(w.hits.Load(), 10) + " sampled response(s)"
}

// Evidence renders one redacted line per retained finding: kind, masked form
// and compliance reference. Raw values are never present.
func (w *Watch) Evidence() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.findings))
	for _, f := range w.findings {
		line := "DLP LEAK [" + string(f.kind) + "] " + f.masked
		if f.refs != "" {
			line += " (" + f.refs + ")"
		}
		out = append(out, line)
	}
	return out
}
