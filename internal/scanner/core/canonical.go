package core

import "github.com/asadbekabdulboqiyev/sift/internal/finding"

// Canonical converts a scanner Vuln into the shared finding model
// (phase-1 adapter, audit W2). Fields the legacy shape does not carry
// (confidence, CWE, location, evidence) stay at their zero values rather
// than being invented. One-way by design for now: the canonical model is
// a superset, and a reverse conversion would silently drop its
// extra fields.
func (v Vuln) Canonical() finding.Finding {
	return finding.Finding{
		ID:          v.ID,
		Severity:    v.Severity,
		Title:       v.Title,
		Description: v.Description,
		Remediation: v.Remediation,
	}
}
