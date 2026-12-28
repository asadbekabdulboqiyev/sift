package scanner

import "github.com/asadbekabdulboqiyev/sift/internal/finding"

// Canonical converts a scanner Vulnerability into the shared finding
// model (phase-2 adoption, audit W2). Fields with no canonical
// counterpart (Category, CVSS, Parameter, References, PoC) are dropped
// here and remain available on the original value for callers that need
// them. Confidence stays at the canonical zero (Unchecked): scanner
// findings encode confidence as an Evidence prefix, which converters
// lift separately via shared.SplitEvidenceConfidence — inventing a
// canonical confidence here would double-count that signal.
func (v Vulnerability) Canonical() finding.Finding {
	return finding.Finding{
		ID:          v.ID,
		Severity:    v.Severity,
		Title:       v.Title,
		Impact:      v.Impact,
		Location:    v.URL,
		Remediation: v.Remediation,
		Evidence:    v.Evidence,
		CWE:         v.CWE,
	}
}
