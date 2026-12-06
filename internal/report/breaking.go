package report

// breaking.go — the automatic breaking-point forecast.
//
// Every completed load test measures exactly one operating point: how many
// users, how many requests per second, a latency distribution and an error
// rate. That point says nothing directly about how much headroom is left, so
// an operator reads "p99 340 ms" and still has to guess whether the next
// hundred users are fine or fatal.
//
// This file turns the measured point into an explicit, bounded forecast using
// the same tail approximation the digital twin uses (an M/M/1-style queue:
// p99 = tailFactor * service / (1 - utilisation)). The service time is the
// measured p50 and the utilisation is derived from the measured p99, so the
// curve passes through the point that was actually observed. The forecast is
// an estimate, never a guarantee, and it is labelled as one.
//
// Thresholds (the ones the dashboard and the product promise):
//
//	safe   p99 < 500 ms and error rate < 1%
//	crash  p99 > 2000 ms or error rate > 5%
//
// When the run carries too little evidence the result is NOT_MEASURABLE with
// a reason, never an invented number.

import (
	"fmt"
	"math"
	"time"
)

// tailFactor is p99/mean for an exponential service time: ln(100) ≈ 4.605.
const tailFactor = 4.605

// Breaking thresholds, in milliseconds / percent.
const (
	SafeP99MS      = 500.0
	CrashP99MS     = 2000.0
	SafeErrorPct   = 1.0
	CrashErrorPct  = 5.0
	minSampleCount = 200
)

// CurvePoint is one point of the projected load-to-crash curve.
type CurvePoint struct {
	Users        int64   `json:"users"`
	RPS          float64 `json:"rps"`
	P99MS        float64 `json:"p99_ms"`
	ErrorRatePct float64 `json:"error_rate_pct"`
}

// BreakingPoint is the automatic crash forecast attached to a run report.
type BreakingPoint struct {
	Status string `json:"status"` // measurable | not_measurable
	Reason string `json:"reason,omitempty"`

	CurrentUsers int64   `json:"current_users"`
	CurrentRPS   float64 `json:"current_rps"`
	P99MS        float64 `json:"p99_ms"`
	P50MS        float64 `json:"p50_ms"`
	ErrorRatePct float64 `json:"error_rate_pct"`

	MaxSafeUsers        int64   `json:"max_safe_users"`
	MaxSafeRPS          float64 `json:"max_safe_rps"`
	EstimatedCrashUsers int64   `json:"estimated_crash_users"`
	EstimatedCrashRPS   float64 `json:"estimated_crash_rps"`

	HeadroomMultiplier float64 `json:"headroom_multiplier"`
	HeadroomLabel      string  `json:"headroom_label"`
	BottleneckSignal   string  `json:"bottleneck_signal"`

	// Curve is the projected response curve, for the dashboard graph.
	Curve []CurvePoint `json:"curve,omitempty"`

	// Model names the approximation so a reader never mistakes it for a
	// measurement.
	Model string `json:"model"`
}

// Forecast computes the breaking-point block for a completed report.
func Forecast(r Report) *BreakingPoint {
	reqs := r.TotalRequests
	if reqs < minSampleCount {
		return &BreakingPoint{
			Status:       "not_measurable",
			Reason:       fmt.Sprintf("only %d requests were sampled; at least %d are needed to fit a curve", reqs, minSampleCount),
			CurrentUsers: r.ActiveUsers, CurrentRPS: round2(r.RPS), ErrorRatePct: round2(r.ErrorRatePct),
			Model: "M/M/1 tail approximation",
		}
	}
	p99 := float64(r.Overall.P99) / float64(time.Millisecond)
	p50 := float64(r.Overall.P50) / float64(time.Millisecond)
	users := r.ActiveUsers
	rps := r.RPS
	switch {
	case users <= 0:
		return notMeasurable(r, p99, p50, "the run recorded no concurrent users")
	case rps <= 0:
		return notMeasurable(r, p99, p50, "the run recorded no throughput")
	case p99 <= 0 || p50 <= 0:
		return notMeasurable(r, p99, p50, "latency percentiles are missing")
	case p99 < p50:
		return notMeasurable(r, p99, p50, "p99 is below p50; the latency sample is inconsistent")
	}

	errPct := r.ErrorRatePct
	u0 := 1 - tailFactor*p50/p99
	if u0 < 0.05 {
		u0 = 0.05
	}
	if u0 > 0.95 {
		u0 = 0.95
	}
	capUsers := float64(users) / u0
	capRPS := rps / u0

	// Utilisation at which the latency crosses a threshold.
	rhoForP99 := func(ms float64) float64 {
		rho := 1 - tailFactor*p50/ms
		if rho < 0 {
			return 0
		}
		if rho > 0.999 {
			return 0.999
		}
		return rho
	}
	// Utilisation at which the error rate crosses a threshold, assuming the
	// error rate grows with queue length the way latency does.
	rhoForErr := func(pct float64) float64 {
		if errPct <= 0 {
			return 0.999
		}
		rho := 1 - (1-u0)*errPct/pct
		if rho < 0 {
			return 0
		}
		if rho > 0.999 {
			return 0.999
		}
		return rho
	}

	safeRhoLat := rhoForP99(SafeP99MS)
	crashRhoLat := rhoForP99(CrashP99MS)
	safeRhoErr := rhoForErr(SafeErrorPct)
	crashRhoErr := rhoForErr(CrashErrorPct)

	safeRho := math.Min(safeRhoLat, safeRhoErr)
	if errPct >= SafeErrorPct {
		safeRho = math.Min(safeRho, u0)
	}
	crashRho := math.Min(crashRhoLat, crashRhoErr)
	if errPct >= CrashErrorPct {
		// Already past the crash threshold: the crash point is where we are,
		// not an extrapolated zero.
		crashRho = u0
	}
	if crashRho <= safeRho {
		crashRho = safeRho + 0.01
	}

	safeUsers := int64(math.Floor(capUsers * safeRho))
	if safeUsers < 0 {
		safeUsers = 0
	}
	crashUsers := int64(math.Floor(capUsers * crashRho))
	if crashUsers < 0 {
		crashUsers = 0
	}

	bottleneck := "Latency saturation (queue buildup)"
	if crashRhoErr < crashRhoLat || errPct >= CrashErrorPct {
		bottleneck = "Error rate spike"
	} else if errPct >= SafeErrorPct {
		bottleneck = "Error rate rising"
	}

	headroom := float64(crashUsers) / float64(users)
	label := fmt.Sprintf("%.1fx current load before crash", headroom)
	if crashUsers <= users {
		label = "at or past the breaking point"
	}

	bp := &BreakingPoint{
		Status:              "measurable",
		CurrentUsers:        users,
		CurrentRPS:          round2(rps),
		P99MS:               round2(p99),
		P50MS:               round2(p50),
		ErrorRatePct:        round2(errPct),
		MaxSafeUsers:        safeUsers,
		MaxSafeRPS:          round2(capRPS * safeRho),
		EstimatedCrashUsers: crashUsers,
		EstimatedCrashRPS:   round2(capRPS * crashRho),
		HeadroomMultiplier:  round2(headroom),
		HeadroomLabel:       label,
		BottleneckSignal:    bottleneck,
		Model:               "M/M/1 tail approximation",
	}
	bp.Curve = projectCurve(capUsers, capRPS, p50, u0, errPct, crashUsers)
	return bp
}

func notMeasurable(r Report, p99, p50 float64, reason string) *BreakingPoint {
	return &BreakingPoint{
		Status: "not_measurable", Reason: reason,
		CurrentUsers: r.ActiveUsers, CurrentRPS: round2(r.RPS),
		P99MS: round2(p99), P50MS: round2(p50), ErrorRatePct: round2(r.ErrorRatePct),
		Model: "M/M/1 tail approximation",
	}
}

// projectCurve samples the fitted model from a light load to past the crash
// point so the dashboard can draw the safe, warning and crash zones.
func projectCurve(capUsers, capRPS, p50, u0, errPct float64, crashUsers int64) []CurvePoint {
	if capUsers <= 0 || p50 <= 0 {
		return nil
	}
	maxUsers := float64(crashUsers) * 1.25
	if maxUsers < 10 {
		maxUsers = 10
	}
	const points = 28
	out := make([]CurvePoint, 0, points)
	for i := 1; i <= points; i++ {
		u := maxUsers * float64(i) / points
		rho := u / capUsers
		if rho > 0.995 {
			rho = 0.995
		}
		p99 := tailFactor * p50 / (1 - rho)
		if p99 > 10000 {
			p99 = 10000
		}
		err := 0.0
		if errPct > 0 {
			err = errPct * (1 - u0) / (1 - rho)
			if err > 100 {
				err = 100
			}
		}
		out = append(out, CurvePoint{
			Users:        int64(math.Round(u)),
			RPS:          round2(capRPS * rho),
			P99MS:        round2(p99),
			ErrorRatePct: round2(err),
		})
	}
	return out
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
