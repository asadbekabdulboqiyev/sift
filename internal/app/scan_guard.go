package app

import (
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// ScanScope resolves the probe scope: allow-all widens to nil (guard
// AllowAll), an explicit allow list wins, otherwise just the target host.
// Shared by the dashboard pentest and OWASP handlers (previously two
// copies of the same switch, audit W6 dedup 2026-12-08).
func ScanScope(allowAll bool, allow []string, targetHost string) []string {
	switch {
	case allowAll:
		return nil
	case len(allow) > 0:
		return allow
	default:
		return []string{targetHost}
	}
}

// NewScanGuard builds the authorization Guard every browser scan uses:
// same scope, rate/budget/timeout bounds, intrusive gate and dry-run
// posture, with the gate decision's class re-applied at dial time via
// authz.DialControl. Single construction site for the dashboard pentest
// and OWASP handlers (previously duplicated literals).
func NewScanGuard(scope []string, allowAll, intrusive, dryRun bool, rps float64, budget int64, timeout time.Duration, class authz.Class) (*scanner.Guard, error) {
	return scanner.NewGuard(scanner.GuardConfig{
		Allow:       scope,
		AllowAll:    allowAll,
		Intrusive:   intrusive,
		RPS:         rps,
		MaxRequests: budget,
		Timeout:     timeout,
		DryRun:      dryRun,
		DialControl: authz.DialControl(class),
	})
}
