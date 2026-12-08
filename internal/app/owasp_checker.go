package app

import "github.com/asadbekabdulboqiyev/sift/internal/scanner"

// NewBoundOWASPChecker is the single place an OWASP checker is wired to a
// Guard: Requester (every probe through the gate) and DialControl (the
// checker's own dial paths — deprecated-TLS probe etc. — stay behind the
// same authorization decision). Used by the dashboard OWASP/pentest
// handlers and the audit360 lightweight stage; previously each site
// wired this by hand (audit W6).
func NewBoundOWASPChecker(target string, gate *scanner.Guard) *scanner.OWASPChecker {
	checker := scanner.NewOWASPChecker(target)
	checker.Requester = gate
	if gate != nil {
		checker.DialControl = gate.DialControl()
	}
	return checker
}
