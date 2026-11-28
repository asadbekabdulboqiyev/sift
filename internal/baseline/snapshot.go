// Package baseline implements cryptographically signed performance baselines
// and drift checks for Sift reports.
//
// A baseline is a signed snapshot of one load-test report. Later runs are
// compared against that snapshot with report.Compare; the resulting deltas are
// checked against explicit thresholds so CI can fail on real regressions
// instead of guessing whether a run is "good".
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// Snapshot is the deterministic, signed subset of a load-test report.
//
// Durations are stored as time.Duration (nanoseconds) so extraction never
// rounds the measured values. SecurityFindings is zero until the report
// schema carries security results; SecurityAvailable records that absence so
// severity thresholds are explicitly skipped rather than silently passed.
type Snapshot struct {
	Name              string        `json:"name"`
	BaseURL           string        `json:"base_url"`
	LoadProfile       string        `json:"load_profile"`
	TotalRequests     uint64        `json:"total_requests"`
	TotalErrors       uint64        `json:"total_errors"`
	ErrorRatePct      float64       `json:"error_rate_pct"`
	RPS               float64       `json:"rps"`
	P50               time.Duration `json:"p50_ns"`
	P95               time.Duration `json:"p95_ns"`
	P99               time.Duration `json:"p99_ns"`
	Avg               time.Duration `json:"avg_ns"`
	SecurityFindings  int           `json:"security_findings"`
	SecurityAvailable bool          `json:"security_available"`
	CreatedAt         time.Time     `json:"created_at"`
	ReportDigest      string        `json:"report_digest"`
}

// FromReport extracts a snapshot from a report.
//
// CreatedAt comes from the report's own timestamps, never from time.Now(), so
// extracting the same report twice produces byte-identical snapshots. The
// digest is SHA-256 over the canonical JSON encoding of the report (encoding/json
// sorts map keys), independent of whitespace in the original file.
func FromReport(r *report.Report) Snapshot {
	if r == nil {
		return Snapshot{}
	}
	createdAt := r.StartedAt
	if createdAt.IsZero() {
		createdAt = r.EndedAt
	}
	return Snapshot{
		Name:              r.Name,
		BaseURL:           r.BaseURL,
		LoadProfile:       r.LoadProfile,
		TotalRequests:     r.TotalRequests,
		TotalErrors:       r.TotalErrors,
		ErrorRatePct:      r.ErrorRatePct,
		RPS:               r.RPS,
		P50:               r.Overall.P50,
		P95:               r.Overall.P95,
		P99:               r.Overall.P99,
		Avg:               r.Overall.Avg,
		SecurityFindings:  0,
		SecurityAvailable: false,
		CreatedAt:         createdAt,
		ReportDigest:      digestReport(r),
	}
}

// digestReport hashes the canonical JSON form of a report. An invalid
// RawMessage field makes json.Marshal fail; such a report cannot be trusted as
// a baseline, so it gets an empty digest and Envelope.Verify rejects it.
func digestReport(r *report.Report) string {
	data, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ShortDigest renders a digest for human output without hiding mismatches:
// twelve hex characters are enough to tell two baselines apart in a list.
func ShortDigest(digest string) string {
	if len(digest) <= 12 {
		return digest
	}
	return digest[:12]
}

// formatDuration renders a measured duration for terminal output.
func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "0"
	}
	return fmt.Sprintf("%.2f ms", ms(d))
}

// ms converts a duration to milliseconds for percentage calculations.
func ms(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
