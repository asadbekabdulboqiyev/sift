package engine

import (
	"math"
	"testing"
)

func TestCapacitySearchConvergesWithinTwoPercent(t *testing.T) {
	// True breaking threshold is 100 users. The search should converge to a
	// bracket whose relative gap is <= 2%.
	const trueBreak = 100
	s := NewCapacitySearchState(10, 500, 0.02)

	var probes []int
	for {
		users, ok := s.Next()
		if !ok {
			break
		}
		probes = append(probes, users)
		broken := users >= trueBreak
		rps := float64(users) * 10
		p99 := 100.0
		errPct := 0.0
		if broken {
			p99 = 2500
			errPct = 8.0
		}
		s.Observe(users, broken, rps, p99, errPct)
		if len(probes) > 100 {
			t.Fatal("search did not converge")
		}
	}

	if !s.Converged() {
		t.Fatal("expected converged search")
	}
	inf := s.Inflection()
	if inf.Mode != "aimd_binary_search" {
		t.Fatalf("mode=%q", inf.Mode)
	}
	if inf.BrokenUsers < trueBreak {
		t.Fatalf("broken_users=%d < true break %d", inf.BrokenUsers, trueBreak)
	}
	if inf.SafeUsers >= trueBreak {
		t.Fatalf("safe_users=%d >= true break %d", inf.SafeUsers, trueBreak)
	}
	if inf.Accuracy > 0.02+1e-9 {
		t.Fatalf("accuracy=%.4f want <= 0.02", inf.Accuracy)
	}
	if inf.Iterations < 4 {
		t.Fatalf("iterations=%d, expected AIMD+binary search to take several probes", inf.Iterations)
	}
	if inf.InflectionUsers != inf.BrokenUsers {
		t.Fatalf("inflection_users=%d want broken_users=%d", inf.InflectionUsers, inf.BrokenUsers)
	}
	if inf.InflectionP99MS <= 0 || inf.InflectionRPS <= 0 {
		t.Fatalf("missing inflection telemetry: %+v", inf)
	}

	// Verify AIMD shape: first probes grow additively before first break.
	// Starting at 10, additive step 10 => 10,20,30,...
	if len(probes) < 3 || probes[0] != 10 || probes[1] != 20 || probes[2] != 30 {
		t.Fatalf("expected additive increase prefix, got %v", probes[:min(5, len(probes))])
	}
}

func TestCapacitySearchBinaryNarrowsBracket(t *testing.T) {
	// Force a bracket quickly: 50 safe, 100 broken, true break at 73.
	s := NewCapacitySearchState(50, 200, 0.02)
	// probe 50 -> safe
	users, ok := s.Next()
	if !ok || users != 50 {
		t.Fatalf("first probe=%d ok=%v", users, ok)
	}
	s.Observe(50, false, 500, 120, 0)
	// probe 100 (additive +50) -> broken
	users, ok = s.Next()
	if !ok || users != 100 {
		t.Fatalf("second probe=%d ok=%v", users, ok)
	}
	s.Observe(100, true, 700, 3000, 10)

	// Now binary search should probe midpoint 75.
	users, ok = s.Next()
	if !ok || users != 75 {
		t.Fatalf("third probe=%d ok=%v, want 75", users, ok)
	}
	s.Observe(75, true, 650, 2200, 6) // broken

	users, ok = s.Next()
	if !ok || users != 62 {
		t.Fatalf("fourth probe=%d ok=%v, want 62", users, ok)
	}
	s.Observe(62, false, 600, 180, 0.2) // safe

	// Continue until convergence.
	for i := 0; i < 20; i++ {
		users, ok = s.Next()
		if !ok {
			break
		}
		broken := users >= 73
		p99 := 150.0
		errPct := 0.1
		if broken {
			p99 = 2100
			errPct = 7
		}
		s.Observe(users, broken, float64(users)*10, p99, errPct)
	}
	if !s.Converged() {
		t.Fatal("not converged")
	}
	inf := s.Inflection()
	if inf.SafeUsers >= 73 || inf.BrokenUsers < 73 {
		t.Fatalf("bracket [%d,%d] does not contain true break 73", inf.SafeUsers, inf.BrokenUsers)
	}
	gap := float64(inf.BrokenUsers-inf.SafeUsers) / float64(inf.BrokenUsers)
	if gap > 0.02+1e-9 {
		t.Fatalf("gap %.4f > 2%%", gap)
	}
}

func TestCapacitySearchBrokenOnFirstProbe(t *testing.T) {
	s := NewCapacitySearchState(100, 200, 0.02)
	users, _ := s.Next()
	if users != 100 {
		t.Fatalf("first=%d", users)
	}
	s.Observe(100, true, 50, 5000, 90) // broken immediately
	// multiplicative decrease
	users, ok := s.Next()
	if !ok {
		t.Fatal("expected decrease probe")
	}
	if users >= 100 || users != 50 {
		t.Fatalf("expected MD to 50, got %d", users)
	}
	s.Observe(users, false, 400, 120, 0)
	// now binary search between 50 and 100
	for i := 0; i < 20; i++ {
		users, ok = s.Next()
		if !ok {
			break
		}
		broken := users >= 80
		p99 := 100.0
		errPct := 0.0
		if broken {
			p99 = 3000
			errPct = 12
		}
		s.Observe(users, broken, float64(users)*5, p99, errPct)
	}
	inf := s.Inflection()
	if !inf.Converged {
		t.Fatalf("not converged: %+v", inf)
	}
	if inf.SafeUsers >= 80 || inf.BrokenUsers < 80 {
		t.Fatalf("bad bracket: %+v", inf)
	}
}

func TestCapacitySearchNoBreakUpToMax(t *testing.T) {
	s := NewCapacitySearchState(50, 120, 0.02)
	for i := 0; i < 50; i++ {
		users, ok := s.Next()
		if !ok {
			break
		}
		s.Observe(users, false, float64(users)*8, 90, 0)
	}
	inf := s.Inflection()
	if !inf.Converged {
		t.Fatalf("expected converged: %+v", inf)
	}
	if inf.BrokenUsers != 0 {
		t.Fatalf("unexpected break: %+v", inf)
	}
	if inf.SafeUsers != 120 {
		t.Fatalf("safe_users=%d want 120", inf.SafeUsers)
	}
	if inf.Reason == "" {
		t.Fatalf("expected reason for no-break result")
	}
}

func TestCapacitySearchInflectionTelemetrySealedFields(t *testing.T) {
	s := NewCapacitySearchState(10, 100, 0.02)
	_, _ = s.Next()
	s.Observe(10, false, 100, 80, 0.1)
	_, _ = s.Next()
	s.Observe(20, true, 150, 2400, 7.5)
	inf := s.Inflection()
	if inf.Mode != "aimd_binary_search" {
		t.Fatalf("mode=%q", inf.Mode)
	}
	if inf.SafeUsers != 10 || inf.BrokenUsers != 20 {
		t.Fatalf("bounds safe=%d broken=%d", inf.SafeUsers, inf.BrokenUsers)
	}
	if inf.InflectionRPS != 150 || inf.InflectionP99MS != 2400 || inf.InflectionErrorPct != 7.5 {
		t.Fatalf("inflection telemetry not recorded: %+v", inf)
	}
	if math.IsNaN(inf.Accuracy) || math.IsInf(inf.Accuracy, 0) {
		t.Fatalf("accuracy not finite: %v", inf.Accuracy)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
