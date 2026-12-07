package audit360

import "github.com/asadbekabdulboqiyev/sift/internal/pentest"

// attackSurfaceFor turns the report's findings into the attack-surface graph.
// The 360 findings carry no per-finding URL, so every path starts at the
// audited target; the graph engine still groups them by weakness and impact.
func attackSurfaceFor(target string, findings []Finding) *pentest.Graph {
	rows := make([]pentest.Finding, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, pentest.Finding{
			Title:       f.Title,
			Severity:    f.Severity,
			URL:         target,
			Evidence:    f.Evidence,
			Impact:      f.ImpactSummary,
			Description: f.Remediation,
		})
	}
	return pentest.BuildGraph(target, rows)
}
