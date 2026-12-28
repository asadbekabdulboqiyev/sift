package app

import "github.com/asadbekabdulboqiyev/sift/internal/shared"

// CategoryVerdict is one category's merged, coverage-honest verdict.
type CategoryVerdict struct {
	ID     string
	Name   string // checker display name, falling back to the ID
	Status string // PASS / WARNING / FAIL / NOT TESTED (shared.OWASPStatus rule)
}

// CategoryVerdicts merges per-category checker statuses across scanned
// bases into final verdicts, applying the shared coverage-honesty rule
// (internal/shared.OWASPStatus): a category whose probes never reached
// the server is NOT TESTED, never a manufactured PASS. Both dashboard
// surfaces (OWASP view and pentest War Room) assemble their category
// rows from this; previously each carried its own copy of this loop
// (audit W6 dedup, 2026-12-08). Score computation stays with callers —
// the two views deliberately use different denominators (documented at
// their sites).
func CategoryVerdicts(ids []string, statuses, names map[string]string, coverage map[string]int) (verdicts []CategoryVerdict, tested, passed int, notTested []string) {
	verdicts = make([]CategoryVerdict, 0, len(ids))
	for _, id := range ids {
		status := shared.OWASPStatus(statuses[id], coverage[id])
		name := names[id]
		if name == "" {
			name = id
		}
		if status == "NOT TESTED" {
			notTested = append(notTested, id)
		} else {
			tested++
			if status == "PASS" {
				passed++
			}
		}
		verdicts = append(verdicts, CategoryVerdict{ID: id, Name: name, Status: status})
	}
	return verdicts, tested, passed, notTested
}
