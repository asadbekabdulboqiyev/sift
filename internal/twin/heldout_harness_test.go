package twin

// heldout_harness_test.go — Phase D validation harness (audit §5 item 5).
//
// Ground truth is generated ANALYTICALLY from an independent M/M/1 model
// (service rate mu; sojourn ~ Exponential(1/(mu-lambda)), percentiles via
// ln2/ln20/ln100), not by the twin's own formulas. The fitter sees only
// the lowest stage; higher stages are held out. This measures the
// estimator against a known system — it does NOT establish accuracy
// against real servers (no empirical staged reports exist in-repo yet),
// and the pinned characterizations below document the single-point
// estimator's known bias so an improvement (multi-point fit) must
// deliberately update them.
//
// Finding (measured): under exact exponential percentiles the twin's
// rawRef is 1-1/ln100 ≈ 0.783 at ANY load, so fitted capacity ≈
// 1.28 × observed rps regardless of the true service rate. Fitted at
// lambda=400 with mu=1000, capacity lands at ~511 (0.51×mu) and p99 at
// lambda=700 is overpredicted several-fold. Fitted at lambda=850 the
// same estimator lands at ~1086 (1.09×mu). Single-point fits cannot
// identify mu; that is the multi-point fit's job (audit C4).

import (
	"math"
	"math/rand"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

const (
	harnessMu   = 1000.0 // true service rate, req/s
	harnessDurS = 60.0
)

// mm1StageReport builds one operating point of the analytic ground truth.
func mm1StageReport(lambda float64) report.Report {
	meanS := 1.0 / (harnessMu - lambda) // seconds
	p50 := meanS * math.Ln2 * 1000
	p95 := meanS * math.Log(20) * 1000
	p99 := meanS * math.Log(100) * 1000
	total := uint64(lambda * harnessDurS)
	return report.Report{
		Name:          "mm1-stage",
		BaseURL:       "https://example.test",
		LoadProfile:   "steady",
		StartedAt:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		EndedAt:       time.Date(2026, 1, 2, 4, 4, 5, 0, time.UTC),
		Duration:      time.Duration(harnessDurS) * time.Second,
		ActiveUsers:   int64(math.Round(lambda * meanS)),
		TotalRequests: total,
		TotalErrors:   0,
		ErrorRatePct:  0,
		RPS:           lambda,
		Overall: report.StepReport{
			Name: "overall", Requests: total, Errors: 0,
			Min: time.Duration(p50*0.5) * time.Millisecond,
			Avg: time.Duration(meanS*1000) * time.Millisecond,
			Max: time.Duration(p99*1.2) * time.Millisecond,
			P50: time.Duration(p50) * time.Millisecond,
			P95: time.Duration(p95) * time.Millisecond,
			P99: time.Duration(p99) * time.Millisecond,
		},
	}
}

func mm1ActualP99(lambda float64) float64 {
	return (1.0 / (harnessMu - lambda)) * math.Log(100) * 1000
}

func predictP99At(t *testing.T, m Model, lambda float64) float64 {
	t.Helper()
	sc := Scenario{Name: "heldout", Mode: LoopOpen, TargetRPS: lambda, DurationSeconds: 60, Iterations: 200}
	res, err := Simulate(m, sc, 42)
	if err != nil {
		t.Fatalf("Simulate at lambda=%v: %v", lambda, err)
	}
	return res.Summary.P99MS.P50
}

func TestHeldOutHarnessSinglePointBias(t *testing.T) {
	// Fit ONLY on the lowest stage (held-out validation protocol).
	m, err := Fit(mm1StageReport(400), FitOptions{})
	if err != nil {
		t.Fatalf("Fit: %v", err)
	}
	ratio := m.Curve.CapacityRPS / harnessMu
	t.Logf("fit@400: capacity=%.1f true_mu=%.0f ratio=%.3f", m.Curve.CapacityRPS, harnessMu, ratio)
	// Characterization pin (see header): ~0.51 today. If a multi-point
	// fit lands, this bound must be deliberately raised with docs.
	if ratio < 0.40 || ratio > 0.65 {
		t.Fatalf("capacity ratio %.3f outside characterization band [0.40,0.65]", ratio)
	}

	for _, lambda := range []float64{700, 850, 950} {
		pred := predictP99At(t, m, lambda)
		actual := mm1ActualP99(lambda)
		errPct := math.Abs(pred-actual) / actual * 100
		t.Logf("lambda=%.0f: predicted p99=%.1fms actual=%.1fms err=%.0f%%", lambda, pred, actual, errPct)
		if !(pred > mm1ActualP99(400)) {
			t.Fatalf("lambda=%.0f: prediction %.1f does not exceed stage-1 actual — not directional", lambda, pred)
		}
	}
}

func TestHeldOutHarnessFitPointDependence(t *testing.T) {
	// Same estimator fitted near saturation identifies mu far better —
	// the quantitative case for multi-point fitting.
	hi, err := Fit(mm1StageReport(850), FitOptions{})
	if err != nil {
		t.Fatalf("Fit(850): %v", err)
	}
	ratio := hi.Curve.CapacityRPS / harnessMu
	t.Logf("fit@850: capacity=%.1f ratio=%.3f", hi.Curve.CapacityRPS, ratio)
	if ratio < 0.9 || ratio > 1.3 {
		t.Fatalf("fit@850 capacity ratio %.3f outside [0.9,1.3]", ratio)
	}
	pred := predictP99At(t, hi, 950)
	actual := mm1ActualP99(950)
	t.Logf("fit@850 predict@950: pred=%.1fms actual=%.1fms err=%.0f%%", pred, actual, math.Abs(pred-actual)/actual*100)
}

// stagedMM1Report builds a staircase report over the same analytic
// ground truth: stages at lambda = 400/700/850, 10s each.
func stagedMM1Report() report.Report {
	lambdas := []float64{400, 700, 850}
	const stepDur = 10
	var timeline []metrics.TimelineSample
	var cum uint64
	sec := 0
	for _, lambda := range lambdas {
		meanSec := 1.0 / (harnessMu - lambda)
		for s := 0; s < stepDur; s++ {
			sec++
			cum += uint64(lambda)
			timeline = append(timeline, metrics.TimelineSample{
				Second:   sec,
				Requests: cum,
				Errors:   0,
				P50MS:    meanSec * math.Ln2 * 1000,
				P99MS:    meanSec * math.Log(100) * 1000,
			})
		}
	}
	rep := mm1StageReport(850) // Overall = top stage; totals overridden below
	rep.Timeline = timeline
	rep.CapacityPlan = &report.CapacityPlan{Steps: []int{10, 20, 30}, StepDuration: stepDur}
	rep.Duration = time.Duration(len(lambdas)*stepDur) * time.Second
	rep.TotalRequests = cum
	rep.RPS = float64(cum) / float64(len(lambdas)*stepDur)
	rep.ActiveUsers = 30
	return rep
}

// TestHeldOutHarnessMultiPointFitRecoversMu is the quantitative case for
// the staged fit: with three observed loads the service rate is
// identified (capacity within 10% of mu), where the single-point fit on
// the same system's aggregate was 0.50x mu and 814% off at lambda=700.
func TestHeldOutHarnessMultiPointFitRecoversMu(t *testing.T) {
	m, staged, err := FitStaged(stagedMM1Report(), FitOptions{})
	if err != nil {
		t.Fatalf("FitStaged: %v", err)
	}
	if !staged {
		t.Fatal("FitStaged did not take the staged path on a staircase report")
	}
	ratio := m.Curve.CapacityRPS / harnessMu
	t.Logf("staged fit: capacity=%.1f ratio=%.3f low=%.1f high=%.1f", m.Curve.CapacityRPS, ratio, m.Curve.CapacityLowRPS, m.Curve.CapacityHighRPS)
	if ratio < 0.9 || ratio > 1.1 {
		t.Fatalf("staged capacity ratio %.3f outside [0.9,1.1] (mu unrecovered)", ratio)
	}
	pred := predictP99At(t, m, 950)
	actual := mm1ActualP99(950)
	errPct := math.Abs(pred-actual) / actual * 100
	t.Logf("staged predict@950: pred=%.1fms actual=%.1fms err=%.0f%%", pred, actual, errPct)
	if errPct > 40 {
		t.Fatalf("staged p99@950 error %.0f%% exceeds 40%% characterization bound", errPct)
	}
}

// TestFitStagedWithCrashInflatedAggregate is the empirical-harness
// regression (2026-12-08): a real staircase report whose aggregate RPS is
// inflated by crash-stage failed attempts (7554 rps aggregate vs ~172 rps
// real stages) must still take the staged path with sane capacity.
func TestFitStagedWithCrashInflatedAggregate(t *testing.T) {
	rep := stagedMM1Report()
	rep.RPS = 7554 // aggregate incl. crash-stage connection failures
	rep.ErrorRatePct = 97.7
	m, staged, err := FitStaged(rep, FitOptions{})
	if err != nil {
		t.Fatalf("FitStaged: %v", err)
	}
	if !staged {
		t.Fatal("staged path rejected despite usable stages (aggregate contamination?)")
	}
	if ratio := m.Curve.CapacityRPS / harnessMu; ratio < 0.9 || ratio > 1.1 {
		t.Fatalf("capacity ratio %.3f outside [0.9,1.1]", ratio)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("staged model invalid: %v", err)
	}
}

func TestFitStagedFallsBackOnNonStaircase(t *testing.T) {
	m, staged, err := FitStaged(mm1StageReport(400), FitOptions{})
	if err != nil {
		t.Fatalf("FitStaged: %v", err)
	}
	if staged {
		t.Fatal("non-staircase report took the staged path; want single-point fallback")
	}
	// Fallback must be the plain single-point model (0.504x characterization).
	if ratio := m.Curve.CapacityRPS / harnessMu; ratio < 0.40 || ratio > 0.65 {
		t.Fatalf("fallback capacity ratio %.3f, want single-point characterization [0.40,0.65]", ratio)
	}
}

// stagedMM1Noisy builds the analytic staircase with independent per-second
// multiplicative noise on the measured percentiles: a measurement-noise
// model, not a model of the twin's own formulas.
func stagedMM1Noisy(rng *rand.Rand, sigma float64, lambdas []float64) report.Report {
	const stepDur = 10
	var timeline []metrics.TimelineSample
	var cum uint64
	sec := 0
	for _, lambda := range lambdas {
		meanSec := 1.0 / (harnessMu - lambda)
		for s := 0; s < stepDur; s++ {
			sec++
			cum += uint64(lambda)
			noise := math.Exp(rng.NormFloat64() * sigma)
			timeline = append(timeline, metrics.TimelineSample{
				Second: sec, Requests: cum, Errors: 0,
				P50MS: meanSec * math.Ln2 * 1000 * noise,
				P99MS: meanSec * math.Log(100) * 1000 * noise,
			})
		}
	}
	rep := mm1StageReport(lambdas[len(lambdas)-1])
	rep.Timeline = timeline
	rep.CapacityPlan = &report.CapacityPlan{Steps: make([]int, len(lambdas)), StepDuration: stepDur}
	for k := range lambdas {
		rep.CapacityPlan.Steps[k] = (k + 1) * 10
	}
	rep.Duration = time.Duration(len(lambdas)*stepDur) * time.Second
	rep.TotalRequests = cum
	rep.RPS = float64(cum) / float64(len(lambdas)*stepDur)
	rep.ActiveUsers = int64(len(lambdas) * 10)
	return rep
}

// TestStagedCapacityIntervalCoverage measures how often the reported
// [CapacityLowRPS, CapacityHighRPS] range contains the true service rate when
// stage latencies carry measurement noise. Coverage is what turns the range
// from a heuristic into a statement a reader can trust; it is measured here on
// synthetic ground truth only.
func TestStagedCapacityIntervalCoverage(t *testing.T) {
	lambdas := []float64{300, 500, 700, 850}
	const trials = 200
	for _, sigma := range []float64{0.02, 0.05, 0.10} {
		covered, width, ran := 0, 0.0, 0
		for trial := 0; trial < trials; trial++ {
			rng := rand.New(rand.NewSource(int64(trial) + 1))
			m, staged, err := FitStaged(stagedMM1Noisy(rng, sigma, lambdas), FitOptions{})
			if err != nil || !staged {
				continue
			}
			ran++
			if m.Curve.CapacityLowRPS <= harnessMu && harnessMu <= m.Curve.CapacityHighRPS {
				covered++
			}
			width += (m.Curve.CapacityHighRPS - m.Curve.CapacityLowRPS) / harnessMu
		}
		cov := float64(covered) / float64(ran) * 100
		widthPct := width / float64(ran) * 100
		t.Logf("sigma=%.0f%%: coverage=%.1f%% mean_width=%.1f%% of mu (%d/%d fits)",
			sigma*100, cov, widthPct, ran, trials)
		// Floors pinned from the measured run: with the small-sample t
		// quantile the range covers 98.5% (was 92% with z=1.96), so the
		// ratchet holds it at 95 instead of regressing to the bare spread
		// (80.5%) or the max-biased estimate (0.5%). It is still an
		// approximate interval, not a calibrated 95% one.
		if cov < 95 {
			t.Errorf("sigma=%.0f%%: coverage %.1f%% below the measured 95%% floor", sigma*100, cov)
		}
		if widthPct > 8 {
			t.Errorf("sigma=%.0f%%: mean width %.1f%% of mu is wider than 8%%", sigma*100, widthPct)
		}
	}
}
