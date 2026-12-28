package main

// cmd_run_pqc.go - `Sift run --pqc`: seal the run's measured numbers into an
// ss-cert/v7-pqc proof next to the report.

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// runSealedClaims are the leaves of a run's v7 proof: the SLA verdict is the
// always-disclosed grade, every measured number is committed (and disclosed
// only when asked).
func runSealedClaims(r *report.Report) []attest.Claim {
	grade := "NO-SLA"
	if len(r.SLA) > 0 {
		if report.SLAPassed(r.SLA) {
			grade = "PASS"
		} else {
			grade = "FAIL"
		}
	}
	ms := func(d time.Duration) string {
		return strconv.FormatInt(d.Milliseconds(), 10)
	}
	claims := []attest.Claim{
		{Name: "grade", Value: grade},
		{Name: "target", Value: r.BaseURL},
		{Name: "profile", Value: r.LoadProfile},
		{Name: "sla:requests", Value: strconv.FormatUint(r.TotalRequests, 10)},
		{Name: "sla:errors", Value: strconv.FormatUint(r.TotalErrors, 10)},
		{Name: "sla:error_rate_x100", Value: strconv.FormatInt(int64(math.Round(r.ErrorRatePct*100)), 10)},
		{Name: "sla:rps", Value: strconv.FormatInt(int64(math.Round(r.RPS)), 10)},
		{Name: "sla:p50_ms", Value: ms(r.Overall.P50)},
		{Name: "sla:p95_ms", Value: ms(r.Overall.P95)},
		{Name: "sla:p99_ms", Value: ms(r.Overall.P99)},
	}
	// A claim with an empty value carries no information; drop the optional
	// ones instead of signing blanks.
	kept := claims[:0]
	for _, c := range claims {
		if c.Name == "grade" || c.Value != "" {
			kept = append(kept, c)
		}
	}
	claims = kept
	for _, s := range r.SLA {
		verdict := "fail"
		if s.Pass {
			verdict = "pass"
		}
		claims = append(claims, attest.Claim{Name: "sla:check:" + s.Metric, Value: verdict})
	}
	if r.BreakingPoint != nil {
		bp := r.BreakingPoint
		claims = append(claims,
			attest.Claim{Name: "capacity:status", Value: bp.Status},
			attest.Claim{Name: "capacity:max_safe_users", Value: strconv.FormatInt(bp.MaxSafeUsers, 10)},
			attest.Claim{Name: "capacity:crash_users", Value: strconv.FormatInt(bp.EstimatedCrashUsers, 10)},
		)
		if bp.Inflection != nil {
			inf := bp.Inflection
			claims = append(claims,
				attest.Claim{Name: "capacity:inflection:mode", Value: inf.Mode},
				attest.Claim{Name: "capacity:inflection:converged", Value: strconv.FormatBool(inf.Converged)},
				attest.Claim{Name: "capacity:inflection:accuracy_target", Value: strconv.FormatFloat(inf.AccuracyTarget, 'f', 4, 64)},
				attest.Claim{Name: "capacity:inflection:accuracy", Value: strconv.FormatFloat(inf.Accuracy, 'f', 4, 64)},
				attest.Claim{Name: "capacity:inflection:iterations", Value: strconv.Itoa(inf.Iterations)},
				attest.Claim{Name: "capacity:inflection:safe_users", Value: strconv.FormatInt(inf.SafeUsers, 10)},
				attest.Claim{Name: "capacity:inflection:broken_users", Value: strconv.FormatInt(inf.BrokenUsers, 10)},
				attest.Claim{Name: "capacity:inflection:users", Value: strconv.FormatInt(inf.InflectionUsers, 10)},
				attest.Claim{Name: "capacity:inflection:rps", Value: strconv.FormatFloat(inf.InflectionRPS, 'f', 2, 64)},
				attest.Claim{Name: "capacity:inflection:p99_ms", Value: strconv.FormatFloat(inf.InflectionP99MS, 'f', 2, 64)},
				attest.Claim{Name: "capacity:inflection:error_rate_pct", Value: strconv.FormatFloat(inf.InflectionErrorPct, 'f', 2, 64)},
			)
		}
	}
	return claims
}

// emitRunSealedProof builds, seals and writes the v7-pqc proof. The report
// itself is already on disk; this is additional evidence, never a replacement.
func emitRunSealedProof(o *runOptions, r *report.Report, jsonPath string) error {
	keyPath := o.bundleKey
	if keyPath == "" {
		keyPath = defaultCertificateKeyPath()
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		return fmt.Errorf("pqc proof: load signing key: %w", err)
	}
	claims := runSealedClaims(r)
	bundle, err := attest.BuildRedacted(claims, []string{"grade", "target"}, kp, attest.RedactedOptions{Issuer: "Sift assessment"})
	if err != nil {
		return fmt.Errorf("pqc proof: %w", err)
	}
	env, err := buildSealedV7(bundle, claims, true, "")
	if err != nil {
		return fmt.Errorf("pqc proof: %w", err)
	}
	out := strings.TrimSuffix(jsonPath, filepath.Ext(jsonPath)) + ".sealed.json"
	if err := writeSealedV7(out, env); err != nil {
		return fmt.Errorf("pqc proof: write %s: %w", out, err)
	}
	fmt.Fprintf(os.Stderr, "  %s (ss-cert/v7-pqc, verify with: Sift certificate %s --allow-unpinned)\n", out, out)
	return nil
}
