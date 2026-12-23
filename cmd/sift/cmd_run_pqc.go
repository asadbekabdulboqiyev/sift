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
