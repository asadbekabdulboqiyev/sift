package baseline

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

func syntheticReport() *report.Report {
	return &report.Report{
		Name:          "golden",
		BaseURL:       "http://127.0.0.1:9301/hit",
		LoadProfile:   "steady",
		StartedAt:     time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC),
		EndedAt:       time.Date(2026, 11, 28, 10, 0, 10, 0, time.UTC),
		TotalRequests: 50000,
		TotalErrors:   50,
		ErrorRatePct:  0.1,
		RPS:           5000,
		Overall: report.StepReport{
			Name: "overall",
			P50:  10 * time.Millisecond,
			P95:  30 * time.Millisecond,
			P99:  45 * time.Millisecond,
			Avg:  12 * time.Millisecond,
		},
	}
}

func signReport(t *testing.T, r *report.Report) *Envelope {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	env := &Envelope{Snapshot: FromReport(r)}
	if err := Sign(env, kp); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return env
}

func reasonsText(v Verdict) string { return strings.Join(v.Reasons, " | ") }

func TestCheckP95RegressionFails(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.Overall.P95 = 35400 * time.Microsecond // +18%

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusFail {
		t.Fatalf("Status = %s, want FAIL; reasons: %s", v.Status, reasonsText(v))
	}
	if !v.Signed {
		t.Error("Signed = false for a verified baseline")
	}
	if v.Compare == nil || v.Compare.P95Diff < 5.39 {
		t.Errorf("CompareResult was not reused: %+v", v.Compare)
	}
	text := reasonsText(v)
	if !strings.Contains(text, "p95 +18.0%") || !strings.Contains(text, "exceeds 10.0% limit") {
		t.Errorf("reason lacks exact numbers: %s", text)
	}
}

func TestCheckErrorRateFails(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.ErrorRatePct = 1.5
	current.TotalErrors = 750

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusFail {
		t.Fatalf("Status = %s, want FAIL; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "error rate +1.40 pp exceeds 1.00 pp limit") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
}

func TestCheckRPSDropFails(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.RPS = 4400 // -12%

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusFail {
		t.Fatalf("Status = %s, want FAIL; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "RPS dropped 12.0% exceeds 10.0% limit") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
}

// TestCheckP99RegressionFails locks the p99 hard gate. Before this test the
// only uncovered threshold branch in Check was p99: the metric row was
// rendered but nothing proved a >20% tail-latency drift actually fails CI.
func TestCheckP99RegressionFails(t *testing.T) {
	// Arrange: baseline p99 is 45ms; 60ms is a +33.3% increase.
	base := syntheticReport()
	current := *base
	current.Overall.P99 = 60 * time.Millisecond

	// Act
	v := Check(&current, signReport(t, base), DefaultThresholds())

	// Assert
	if v.Status != StatusFail {
		t.Fatalf("Status = %s, want FAIL; reasons: %s", v.Status, reasonsText(v))
	}
	if text := reasonsText(v); !strings.Contains(text, "p99 +33.3% exceeds 20.0% limit") {
		t.Errorf("reason lacks exact p99 numbers: %s", text)
	}
	if out := RenderVerdict(v); !strings.Contains(out, "p99 latency") {
		t.Errorf("rendered verdict omits the p99 row:\n%s", out)
	}
}

func TestCheckRequestDropFails(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.TotalRequests = 37500 // -25%

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusFail {
		t.Fatalf("Status = %s, want FAIL; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "requests dropped 25.0% exceeds 20.0% limit") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
}

func TestCheckImprovementPasses(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.Overall.P50 = 8 * time.Millisecond
	current.Overall.P95 = 25 * time.Millisecond
	current.Overall.P99 = 35 * time.Millisecond
	current.Overall.Avg = 9 * time.Millisecond
	current.TotalRequests = 51000
	current.TotalErrors = 25
	current.ErrorRatePct = 0.05
	current.RPS = 6000

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusPass {
		t.Fatalf("Status = %s, want PASS; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "all thresholds passed") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
	if v.Compare == nil || v.Compare.Regression {
		t.Errorf("Compare unexpectedly regressed: %+v", v.Compare)
	}
}

func TestCheckThresholdAdjustment(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.Overall.P95 = 35400 * time.Microsecond

	relaxed := DefaultThresholds()
	relaxed.MaxP95IncreasePct = 25
	v := Check(&current, signReport(t, base), relaxed)
	if v.Status == StatusFail {
		t.Fatalf("relaxed threshold still failed: %s", reasonsText(v))
	}
	if strings.Contains(reasonsText(v), "exceeds 25.0% limit") {
		t.Errorf("p95 should be within the relaxed limit: %s", reasonsText(v))
	}

	strict := DefaultThresholds()
	strict.MaxP95IncreasePct = 15
	v = Check(&current, signReport(t, base), strict)
	if v.Status != StatusFail {
		t.Fatalf("tightened threshold did not fail: %s", reasonsText(v))
	}
}

func TestCheckNearLimitWarns(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.Overall.P95 = 32700 * time.Microsecond // +9%

	v := Check(&current, signReport(t, base), DefaultThresholds())
	if v.Status != StatusWarn {
		t.Fatalf("Status = %s, want WARN; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "approaches 10.0% limit") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
}

func TestCheckInvalidSignatureFails(t *testing.T) {
	base := syntheticReport()
	env := signReport(t, base)
	env.Snapshot.Name = "tampered"

	v := Check(base, env, DefaultThresholds())
	if v.Status != StatusFail || v.Signed {
		t.Fatalf("Status/Signed = %s/%v, want FAIL/false", v.Status, v.Signed)
	}
	if !strings.Contains(reasonsText(v), "baseline signature invalid") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
	// The rendered verdict must blame the signature itself (INVALID), not fall
	// through to a generic NOT CHECKED or an unverified line.
	out := RenderVerdict(v)
	if !strings.Contains(out, "signature=INVALID") {
		t.Errorf("verdict does not label the signature INVALID:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("RenderVerdict emitted ANSI escapes to a non-terminal writer")
	}
}

func TestCheckMissingInputsFail(t *testing.T) {
	base := syntheticReport()
	if v := Check(nil, signReport(t, base), DefaultThresholds()); v.Status != StatusFail {
		t.Errorf("nil current: Status = %s", v.Status)
	}
	if v := Check(base, nil, DefaultThresholds()); v.Status != StatusFail {
		t.Errorf("nil baseline: Status = %s", v.Status)
	}
}

func TestCheckSecurityThresholdSkippedWhenUnavailable(t *testing.T) {
	base := syntheticReport()
	th := DefaultThresholds()
	th.MaxSeverityRegression = 5

	v := Check(base, signReport(t, base), th)
	if v.Status != StatusPass {
		t.Fatalf("Status = %s, want PASS; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(RenderVerdict(v), "increase limit 5 skipped") {
		t.Error("rendered verdict does not explain the skipped security threshold")
	}
}

func TestCheckUsesRealReportFixture(t *testing.T) {
	base := loadFixture(t)
	env := signReport(t, base)

	v := Check(base, env, DefaultThresholds())
	if v.Status != StatusPass {
		t.Fatalf("identical fixture Status = %s; reasons: %s", v.Status, reasonsText(v))
	}
	if v.Compare == nil || v.Compare.BaselineName != "quick-test" {
		t.Errorf("Compare did not use the real fixture: %+v", v.Compare)
	}

	current := *base
	current.Overall.P95 = 5 * time.Millisecond // baseline p95 is 0 in this fixture
	v = Check(&current, env, DefaultThresholds())
	if v.Status != StatusFail {
		t.Fatalf("zero-baseline p95 regression Status = %s; reasons: %s", v.Status, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "p95 +100.0%") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
}

func TestRenderVerdictIncludesAllColumns(t *testing.T) {
	base := syntheticReport()
	current := *base
	current.Overall.P95 = 35400 * time.Microsecond
	v := Check(&current, signReport(t, base), DefaultThresholds())

	out := RenderVerdict(v)
	for _, want := range []string{
		"BASELINE & DRIFT", "Metric", "Baseline", "Current", "Change", "Limit", "Status",
		"30.00 ms", "35.40 ms", "+18.0%", "increase <= 10.0%", "FAIL (CI gate)", "VERDICT",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("RenderVerdict missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("RenderVerdict emitted ANSI escapes to a non-terminal writer")
	}
}

func TestClassifyBoundariesAndNonFinite(t *testing.T) {
	tests := []struct {
		name         string
		worse, limit float64
		want         string
	}{
		{"pass", 1, 10, StatusPass},
		{"near limit", 8, 10, StatusWarn},
		{"at limit", 10, 10, StatusWarn},
		{"over limit", 10.1, 10, StatusFail},
		{"zero limit pass", 0, 0, StatusPass},
		{"zero limit breach", 0.1, 0, StatusFail},
		{"nan delta", math.NaN(), 10, StatusFail},
		{"nan limit", 10, math.NaN(), StatusFail},
		{"infinite limit", 10, math.Inf(1), StatusFail},
		{"infinite delta", math.Inf(1), 10, StatusFail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(tc.worse, tc.limit); got != tc.want {
				t.Errorf("classify(%v, %v) = %s, want %s", tc.worse, tc.limit, got, tc.want)
			}
		})
	}
}

func TestCheckRejectsNonFiniteThreshold(t *testing.T) {
	base := syntheticReport()
	th := DefaultThresholds()
	th.MaxP95IncreasePct = math.NaN()
	v := Check(base, signReport(t, base), th)
	if v.Status != StatusFail || v.SignatureLabel != "NOT CHECKED" {
		t.Fatalf("Status=%s SignatureLabel=%q, want FAIL/NOT CHECKED; reasons: %s",
			v.Status, v.SignatureLabel, reasonsText(v))
	}
}

func TestNonFiniteDeltasFailClosed(t *testing.T) {
	if got := increasePct(0, math.NaN()); !math.IsInf(got, 1) {
		t.Errorf("increasePct(0, NaN) = %v, want +Inf", got)
	}
	if got := dropFromChange(math.NaN(), true); !math.IsInf(got, 1) {
		t.Errorf("dropFromChange(NaN) = %v, want +Inf", got)
	}
}

func TestSaveRejectsOversizeEnvelope(t *testing.T) {
	r := syntheticReport()
	r.Name = strings.Repeat("x", int(maxEnvelopeBytes))
	env := &Envelope{Snapshot: FromReport(r)}
	if err := Sign(env, mustKeypair(t)); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	err := NewStore(t.TempDir()).Save("huge", env)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Save oversize envelope err = %v, want size limit error", err)
	}
}

func TestLoadReportLimitedRejectsOversize(t *testing.T) {
	const limit int64 = 1024
	path := filepath.Join(t.TempDir(), "big.json")
	data := bytes.Repeat([]byte(" "), int(limit)+1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	_, err := report.LoadReportLimited(path, limit)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadReportLimited err = %v, want size limit error", err)
	}
}

func TestReadLimitsRejectInvalidBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for _, limit := range []int64{0, -1, math.MaxInt64} {
		if _, err := report.LoadReportLimited(path, limit); err == nil ||
			!strings.Contains(err.Error(), "invalid byte limit") {
			t.Errorf("LoadReportLimited(limit=%d) err = %v, want invalid byte limit", limit, err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, err = readLimitedFrom(f, limit)
		_ = f.Close()
		if err == nil || !strings.Contains(err.Error(), "invalid read limit") {
			t.Errorf("readLimitedFrom(limit=%d) err = %v, want invalid read limit", limit, err)
		}
	}
}

func TestVerifySeparatesFormatFromSignatureFailure(t *testing.T) {
	malformed := signedEnvelope(t)
	malformed.Version++
	err := Verify(malformed)
	if !errors.Is(err, ErrMalformedBaseline) || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("version error = %v, want MALFORMED only", err)
	}

	badDigest := signedEnvelope(t)
	badDigest.Snapshot.ReportDigest = "deadbeef"
	err = Verify(badDigest)
	if !errors.Is(err, ErrMalformedBaseline) || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("digest error = %v, want MALFORMED only", err)
	}

	tampered := signedEnvelope(t)
	tampered.Signature[0] ^= 0x01
	err = Verify(tampered)
	if !errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrMalformedBaseline) {
		t.Fatalf("signature error = %v, want INVALID only", err)
	}
}

func TestCheckMalformedEnvelopeUsesSharedClassifier(t *testing.T) {
	base := syntheticReport()
	env := signReport(t, base)
	env.Version++
	v := Check(base, env, DefaultThresholds())
	if v.Status != StatusFail || v.SignatureLabel != LabelMalformed {
		t.Fatalf("Status/SignatureLabel = %s/%q, want FAIL/%s; reasons: %s",
			v.Status, v.SignatureLabel, LabelMalformed, reasonsText(v))
	}
	if !strings.Contains(reasonsText(v), "baseline integrity check failed") {
		t.Errorf("unexpected reasons: %s", reasonsText(v))
	}
	if out := RenderVerdict(v); !strings.Contains(out, "signature=MALFORMED") {
		t.Errorf("verdict does not label a wire-format failure MALFORMED:\n%s", out)
	}

	if IntegrityLabel(fmt.Errorf("wrapped: %w", ErrMalformedBaseline)) != LabelMalformed ||
		IntegrityLabel(fmt.Errorf("wrapped: %w", ErrInvalidSignature)) != LabelInvalid ||
		IntegrityLabel(os.ErrNotExist) != LabelNotChecked {
		t.Error("IntegrityLabel classification drifted")
	}
	if !IsIntegrityFailure(ErrMalformedBaseline) || !IsIntegrityFailure(ErrInvalidSignature) ||
		IsIntegrityFailure(os.ErrNotExist) {
		t.Error("IsIntegrityFailure classification drifted")
	}
}

func TestEnvelopeLimitValueAndLoadRejectsOversize(t *testing.T) {
	if maxEnvelopeBytes != 8<<20 {
		t.Fatalf("maxEnvelopeBytes = %d, want %d", maxEnvelopeBytes, int64(8<<20))
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.Truncate(8<<20 + 1); err != nil {
		_ = f.Close()
		t.Fatalf("Truncate: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err = NewStore(dir).Load("huge")
	if err == nil || !strings.Contains(err.Error(), "file exceeds 8388608 byte limit") {
		t.Fatalf("Load oversize envelope err = %v, want byte limit error", err)
	}
}

func mustKeypair(t *testing.T) *attest.Keypair {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return kp
}
