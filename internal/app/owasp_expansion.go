package app

import (
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// OWASPExpansion derives one expanded finding's severity, title and
// remediation from a checker finding string and its category's
// remediation list (index-aligned, with the single-entry fallback both
// dashboard and CLI expansions used). Shared by the dashboard pentest
// OWASP expansion and the CLI pentestRunOWASPChecks breakdown so the
// per-finding derivation cannot drift (audit W6 dedup, 2026-12-08).
// Presentation text (impact/description sentences) stays per-caller.
func OWASPExpansion(text string, remediation []string, idx int) (sev, title, rem string) {
	sev, title = shared.ParseOWASPSeverity(text)
	if idx < len(remediation) {
		rem = strings.TrimSpace(remediation[idx])
	}
	if rem == "" && len(remediation) == 1 {
		rem = strings.TrimSpace(remediation[0])
	}
	return sev, title, rem
}
