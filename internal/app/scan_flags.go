package app

import (
	"fmt"
	"time"
)

// ScanFlagLimits bounds the numeric knobs a browser scan request can set.
// DefaultRate differs per surface by design (pentest defaults to its cap;
// the OWASP view defaults to the scanner-wide rate) — everything else is
// validated by one shared rule (audit W6 dedup, 2026-12-08).
type ScanFlagLimits struct {
	DefaultRate    float64
	MaxRate        float64
	DefaultBudget  int64
	MaxBudget      int64
	MaxTimeoutSec  int
	MaxScanSeconds float64
}

// ValidateScanFlags bounds rate/budget/timeout every browser scan knob.
// Zero means "use the default"; anything out of range is a usage error,
// not something to silently clamp — the operator should know what will
// actually be enforced. The budget/rate wall-clock floor is refused past
// MaxScanSeconds so a rate-limited scan cannot hold the HTTP request open
// past the cap.
func ValidateScanFlags(rate float64, budget int64, timeoutSec int, lim ScanFlagLimits) (rps float64, budgetOut int64, timeout time.Duration, err error) {
	rps = rate
	switch {
	case rps == 0:
		rps = lim.DefaultRate
	case rps < 1 || rps > lim.MaxRate:
		return 0, 0, 0, fmt.Errorf("rate must be between 1 and %g, got %g", lim.MaxRate, rps)
	}

	budgetOut = budget
	switch {
	case budgetOut == 0:
		budgetOut = lim.DefaultBudget
	case budgetOut < 1 || budgetOut > lim.MaxBudget:
		return 0, 0, 0, fmt.Errorf("budget must be between 1 and %d, got %d", lim.MaxBudget, budgetOut)
	}

	secs := timeoutSec
	switch {
	case secs == 0:
		secs = 10
	case secs < 1 || secs > lim.MaxTimeoutSec:
		return 0, 0, 0, fmt.Errorf("timeout must be between 1 and %d seconds, got %d", lim.MaxTimeoutSec, secs)
	}

	if seconds := float64(budgetOut) / rps; seconds > lim.MaxScanSeconds {
		return 0, 0, 0, fmt.Errorf(
			"budget/rate is %.0fs, over the %gs cap for a web scan: lower budget or raise rate",
			seconds, lim.MaxScanSeconds)
	}
	return rps, budgetOut, time.Duration(secs) * time.Second, nil
}
