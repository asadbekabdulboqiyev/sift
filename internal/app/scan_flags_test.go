package app

import "testing"

func TestValidateScanFlags(t *testing.T) {
	lim := ScanFlagLimits{DefaultRate: 50, MaxRate: 50, DefaultBudget: 400, MaxBudget: 2000, MaxTimeoutSec: 30, MaxScanSeconds: 120}

	// Zeroes take the defaults.
	rps, budget, timeout, err := ValidateScanFlags(0, 0, 0, lim)
	if err != nil {
		t.Fatal(err)
	}
	if rps != 50 || budget != 400 || timeout.Seconds() != 10 {
		t.Fatalf("defaults = %g/%d/%v, want 50/400/10s", rps, budget, timeout)
	}

	// Out-of-range values are errors, never clamps.
	for name, args := range map[string]struct {
		rps    float64
		budget int64
		secs   int
	}{
		"rate low":            {0.5, 100, 5},
		"rate high":           {51, 100, 5},
		"budget zero-ish neg": {-1, -5, 5},
		"budget high":         {10, 2001, 5},
		"timeout high":        {10, 100, 31},
		// budget/rate = 2000/1 = 2000s >> 120s cap.
		"wall clock": {1, 2000, 5},
	} {
		if _, _, _, err := ValidateScanFlags(args.rps, args.budget, args.secs, lim); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}

	// Distinct default rate (OWASP view uses scanner.DefaultRPS).
	lim2 := lim
	lim2.DefaultRate = 10
	rps2, _, _, err := ValidateScanFlags(0, 0, 0, lim2)
	if err != nil || rps2 != 10 {
		t.Fatalf("owasp-style defaults: rps=%g err=%v, want 10", rps2, err)
	}
}
