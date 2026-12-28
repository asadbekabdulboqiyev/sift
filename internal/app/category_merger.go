package app

import (
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/owasp"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// CategoryMerger owns the multi-base OWASP category merge shared by the
// dashboard pentest and OWASP handlers: per category, worst verdict wins
// across bases, probe coverage sums, display names and remediation
// accumulate, and findings stream to the caller's OnFinding callback in
// scan order. Previously each handler carried its own copy of this loop
// (audit W6 dedup, 2026-12-08); result assembly stays with callers.
type CategoryMerger struct {
	IDs         []string
	Statuses    map[string]string
	Names       map[string]string
	Coverage    map[string]int
	Remediation map[string][]string

	// OnFinding, when set, fires per finding in scan order with the
	// OWASP category (for parallel confidence/evidence/request arrays).
	OnFinding func(base, catID string, cat *owasp.OWASPCategory, idx int, text string)
}

// NewCategoryMerger creates an empty merger for the given category IDs
// (fixed Top-10 order).
func NewCategoryMerger(ids []string) *CategoryMerger {
	return &CategoryMerger{
		IDs:         ids,
		Statuses:    make(map[string]string, len(ids)),
		Names:       make(map[string]string, len(ids)),
		Coverage:    make(map[string]int, len(ids)),
		Remediation: make(map[string][]string, len(ids)),
	}
}

// Add folds one base's checker report into the merged state. coverage is
// the checker's per-category probe coverage for that base.
func (m *CategoryMerger) Add(base string, report *owasp.OWASPReport, coverage map[string]int) {
	for _, id := range m.IDs {
		cat, ok := report.Categories[id]
		if !ok {
			continue
		}
		m.Names[id] = cat.Name
		m.Coverage[id] += coverage[id]
		// Several paths are scanned: keep the worst verdict seen for the
		// category, never the best one.
		m.Statuses[id] = shared.OWASPWorstStatus(m.Statuses[id], cat.Status)
		m.Remediation[id] = append(m.Remediation[id], cat.Remediation...)
		for i, f := range cat.Findings {
			if m.OnFinding != nil {
				m.OnFinding(base, id, cat, i, f)
			}
		}
	}
}
