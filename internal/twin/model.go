// Package twin builds a capacity digital twin from a completed Sift load test
// and answers "what happens at load X?" without sending a single request.
//
// # What the twin is
//
// A Sift run measures one operating point: a throughput, a latency
// distribution and an error rate. The twin turns that point into an
// evidence-driven, versioned model — observed workload, service/capacity
// estimates, confidence and uncertainty — and extrapolates from it with a
// queueing approximation. It is a planning instrument, not a measurement and
// not a guarantee.
//
// # Evidence, uncertainty and honesty
//
// Every derived metric is traceable to collected report evidence. Confidence is
// scored 0-100 with structured reasons based on sample size, duration,
// distribution/stability, missing metrics, model uncertainty and data quality.
// High confidence is never assigned without sufficient evidence. Missing data
// is distinguished from uncertainty. Capacity distinguishes observed RPS from
// estimated sustainable capacity and reports uncertainty intervals; when
// evidence is insufficient the model returns INSUFFICIENT_DATA rather than
// fabricating a number. Simulated outputs are labeled as model-based estimates.
//
// # Capacity derivation
//
// Capacity is extrapolated with an M/M/1 tail approximation anchored to the
// measured operating point. Sustainable capacity additionally accounts for
// latency degradation, errors and saturation signals when available and is
// never treated as a guaranteed maximum.
package twin

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// SchemaVersion identifies the on-disk model and result format.
// v2 adds evidence-based confidence/capacity semantics, uncertainty/intervals,
// validation metadata, and explicit data-quality/sufficiency fields while
// retaining legacy v1-compatible core fields for existing consumers.
const SchemaVersion = "sift.twin/v2"

// SchemaVersionV1 is the legacy on-disk format accepted for backward-compatible
// loading; v1 artifacts are upgraded in-memory to v2 semantics where possible.
const SchemaVersionV1 = "sift.twin/v1"

// Confidence/capacity status labels.
const (
	ConfidenceLowLabel    = "LOW"
	ConfidenceMediumLabel = "MEDIUM"
	ConfidenceHighLabel   = "HIGH"

	CapacitySufficient   = "SUFFICIENT"
	CapacityInsufficient = "INSUFFICIENT_DATA"
	CapacityDegraded     = "DEGRADED_EVIDENCE"

	DataQualityOK     = "OK"
	DataQualityWarn   = "WARN"
	DataQualityInsuff = "INSUFFICIENT"
)

// Capacity model constants. They are exported through ServiceCurve and
// Calibration rather than as package API so callers see the fitted numbers,
// not the internal knobs.
const (
	// tailFraction is the share of a run treated as the p99 tail. A run with
	// 100k requests contributes roughly 1k observations to the estimate, which
	// bounds how well p99 can be known at all.
	tailFraction = 0.01

	// minReferenceUtilization and maxReferenceUtilization clamp the utilisation
	// implied by the measured tail. The lower clamp caps extrapolated capacity
	// at 10x the observed load when the tail is flat; the upper clamp stops a
	// single slow outlier from implying infinite capacity pressure.
	minReferenceUtilization = 0.10
	maxReferenceUtilization = 0.98

	// capacityUncertainty clamp: never claim better than +/-2% or worse than
	// +/-60% from a heuristic that only sees aggregate percentiles.
	minCapacityUncertainty = 0.02
	maxCapacityUncertainty = 0.60

	// openLoopProfile is the Sift load profile that enforces a fixed arrival
	// rate. Every other profile is closed-loop: virtual users wait for their
	// own response before issuing the next request.
	openLoopProfile = "constant-rps"

	// maxFitDurationSeconds and maxFitRequests are sanity limits for a report
	// being fitted. They are deliberately far above any practical run: they
	// exist to reject corrupt files, not to police test length.
	maxFitDurationSeconds = 7 * 24 * 60 * 60
	maxFitRequests        = 1_000_000_000_000
)

// Confidence is the legacy grade attached to a fitted model (kept for
// backward compatibility with v1 consumers). v2 consumers should prefer
// ConfidenceAssessment.
type Confidence string

const (
	// ConfidenceHigh means the run was long enough and large enough that p99
	// rests on a meaningful number of tail observations.
	ConfidenceHigh Confidence = "high"
	// ConfidenceMedium means the estimate is usable for planning but carries
	// visible sampling error.
	ConfidenceMedium Confidence = "medium"
	// ConfidenceLow means the run was short or noisy; treat the capacity
	// estimate as an order of magnitude, not a number.
	ConfidenceLow Confidence = "low"
)

// EvidenceFactor records one structured confidence/data-quality factor.
type EvidenceFactor struct {
	Name        string  `json:"name"`
	Score       float64 `json:"score"`       // 0-100 contribution/quality for this factor
	Weight      float64 `json:"weight"`      // relative weight used in scoring
	Status      string  `json:"status"`      // OK/WARN/MISSING/INSUFFICIENT
	Evidence    string  `json:"evidence"`    // traceable value(s) from collected data
	Impact      string  `json:"impact"`      // how it affects confidence/capacity
	Uncertainty string  `json:"uncertainty"` // uncertainty vs missing-data explanation
}

// ConfidenceAssessment is the evidence-based confidence result (P0).
type ConfidenceAssessment struct {
	Score         float64          `json:"score"`                   // 0-100
	Level         string           `json:"level"`                   // LOW/MEDIUM/HIGH
	Summary       string           `json:"summary"`                 // structured explanation
	Factors       []EvidenceFactor `json:"factors"`                 // sample size, duration, distribution/stability, missing metrics, model uncertainty, data quality
	MissingData   []string         `json:"missing_data,omitempty"`  // explicitly missing inputs/metrics
	Uncertainties []string         `json:"uncertainties,omitempty"` // known uncertainty sources (not missing)
	DataQuality   string           `json:"data_quality"`            // OK/WARN/INSUFFICIENT
	Sufficient    bool             `json:"sufficient_evidence"`
}

// Interval is a numeric uncertainty/confidence interval.
type Interval struct {
	Low    float64 `json:"low"`
	High   float64 `json:"high"`
	Level  float64 `json:"level,omitempty"`  // e.g. 0.95
	Method string  `json:"method,omitempty"` // heuristic/bootstrap description
}

// CapacityAssessment distinguishes observed from sustainable capacity (P0).
type CapacityAssessment struct {
	Status              string    `json:"status"` // SUFFICIENT/INSUFFICIENT_DATA/DEGRADED_EVIDENCE
	ObservedRPS         float64   `json:"observed_rps"`
	ObservedIsMax       bool      `json:"observed_is_max"` // always false by design
	SustainableRPS      *float64  `json:"sustainable_rps,omitempty"`
	SustainableInterval *Interval `json:"sustainable_interval,omitempty"`
	Uncertainty         string    `json:"uncertainty,omitempty"`
	DegradationSignals  []string  `json:"degradation_signals,omitempty"` // latency/errors/saturation/resource pressure
	SaturationObserved  bool      `json:"saturation_observed"`
	ErrorPressure       bool      `json:"error_pressure"`
	LatencyDegradation  bool      `json:"latency_degradation"`
	Notes               []string  `json:"notes,omitempty"`
}

// ModelVersion captures model versioning/parameters/assumptions for
// reproducibility and validation traceability (P1 foundation).
type ModelVersion struct {
	Version           string             `json:"version"`
	Algorithm         string             `json:"algorithm"`
	Parameters        map[string]string  `json:"parameters,omitempty"`
	Assumptions       []string           `json:"assumptions,omitempty"`
	FittedFrom        string             `json:"fitted_from,omitempty"`
	BacktestStatus    string             `json:"backtest_status,omitempty"` // NOT_RUN/OK/WARN/DRIFT/OOD/INSUFFICIENT_DATA
	DriftStatus       string             `json:"drift_status,omitempty"`    // UNKNOWN/NONE/DETECTED
	ValidationNotes   []string           `json:"validation_notes,omitempty"`
	LastValidation    *ValidationRecord  `json:"last_validation,omitempty"`
	ValidationHistory []ValidationRecord `json:"validation_history,omitempty"` // bounded, most recent first
}

// EnsureModelInfo initializes model version metadata for validation updates.
func (m *Model) EnsureModelInfo() {
	if m == nil {
		return
	}
	if m.ModelInfo == nil {
		m.ModelInfo = &ModelVersion{
			Version:        "twin-model/2.0",
			Algorithm:      "mm1-tail-extrapolation",
			BacktestStatus: "NOT_RUN",
			DriftStatus:    "UNKNOWN",
		}
	}
	if strings.TrimSpace(m.ModelInfo.BacktestStatus) == "" {
		m.ModelInfo.BacktestStatus = "NOT_RUN"
	}
	if strings.TrimSpace(m.ModelInfo.DriftStatus) == "" {
		m.ModelInfo.DriftStatus = "UNKNOWN"
	}
}

// ApplyValidationOutcome records a validation/backtest outcome in model metadata.
// This is additive and keeps a bounded note history.
func (m *Model) ApplyValidationOutcome(backtestStatus, driftStatus, note string) {
	if m == nil {
		return
	}
	m.EnsureModelInfo()
	if strings.TrimSpace(backtestStatus) != "" {
		m.ModelInfo.BacktestStatus = strings.TrimSpace(backtestStatus)
	}
	if strings.TrimSpace(driftStatus) != "" {
		m.ModelInfo.DriftStatus = strings.TrimSpace(driftStatus)
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return
	}
	stamped := time.Now().UTC().Format(time.RFC3339) + " " + note
	m.ModelInfo.ValidationNotes = append([]string{stamped}, m.ModelInfo.ValidationNotes...)
	if len(m.ModelInfo.ValidationNotes) > 20 {
		m.ModelInfo.ValidationNotes = m.ModelInfo.ValidationNotes[:20]
	}
}

// ApplyValidationRecord persists a canonical validation/backtest record into the
// model for traceability. It updates derived BacktestStatus/DriftStatus,
// stores the last validation, appends bounded history (most recent first, max 10),
// and appends a bounded timestamped note summarizing leakage/provenance. Additive.
func (m *Model) ApplyValidationRecord(rec ValidationRecord) {
	if m == nil {
		return
	}
	m.EnsureModelInfo()

	backtestStatus := strings.TrimSpace(rec.BacktestStatus)
	driftStatus := strings.TrimSpace(rec.DriftStatus)
	if backtestStatus == "" && rec.Backtest != nil {
		backtestStatus, driftStatus = rec.Backtest.ValidationStatus()
	}
	if backtestStatus == "" && rec.Comparison != nil {
		s, d, _ := ComparisonValidationStatus(*rec.Comparison)
		backtestStatus, driftStatus = s, d
	}
	if backtestStatus == "" {
		backtestStatus = m.ModelInfo.BacktestStatus
	}
	if driftStatus == "" {
		driftStatus = m.ModelInfo.DriftStatus
	}
	m.ModelInfo.BacktestStatus = backtestStatus
	m.ModelInfo.DriftStatus = driftStatus

	rec.BacktestStatus = backtestStatus
	rec.DriftStatus = driftStatus
	if rec.SchemaVersion == "" {
		rec.SchemaVersion = "sift.twin-validation/v1"
	}
	if rec.GeneratedAt == "" {
		rec.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rec.Leakage != nil {
		if strings.TrimSpace(rec.VerificationStatus) == "" {
			rec.VerificationStatus = rec.Leakage.Status
		}
		if !rec.Leakage.Verified && rec.Leakage.Status == LeakageStatusVerifiedNoLeakage {
			// never trust inconsistent flags
			rec.Leakage.Status = LeakageStatusUnverified
			rec.Leakage.Proven = false
		}
	}
	if strings.TrimSpace(rec.VerificationStatus) == "" && rec.Verification != nil {
		rec.VerificationStatus = rec.Verification.Status
	}

	stored := rec
	m.ModelInfo.LastValidation = &stored
	m.ModelInfo.ValidationHistory = append([]ValidationRecord{stored}, m.ModelInfo.ValidationHistory...)
	if len(m.ModelInfo.ValidationHistory) > 10 {
		m.ModelInfo.ValidationHistory = m.ModelInfo.ValidationHistory[:10]
	}

	note := fmt.Sprintf("validation_record: kind=%s status=%s drift=%s", fallbackNonEmpty(rec.Kind, "unknown"), fallbackNonEmpty(backtestStatus, "UNKNOWN"), fallbackNonEmpty(driftStatus, "UNKNOWN"))
	note += " " + summarizeValidationProvenance(rec)
	m.ApplyValidationOutcome(backtestStatus, driftStatus, note)
}

func fallbackNonEmpty(v, alt string) string {
	if strings.TrimSpace(v) == "" {
		return alt
	}
	return strings.TrimSpace(v)
}

func summarizeValidationProvenance(rec ValidationRecord) string {
	parts := []string{}
	if rec.Dataset != nil {
		id := rec.Dataset.ID
		if id == "" {
			id = rec.Dataset.Path
		}
		if id == "" {
			id = rec.Dataset.Kind
		}
		if id != "" {
			parts = append(parts, "dataset="+id)
		}
	} else {
		parts = append(parts, "dataset=none")
	}
	switch {
	case rec.ManifestPath != "":
		parts = append(parts, "manifest="+filepath.Base(rec.ManifestPath))
	case rec.Manifest != nil:
		parts = append(parts, "manifest=embedded")
	default:
		parts = append(parts, "manifest=none")
	}
	if rec.Split != nil && strings.TrimSpace(rec.Split.Strategy) != "" {
		parts = append(parts, "split="+strings.TrimSpace(rec.Split.Strategy))
	} else {
		parts = append(parts, "split=unspecified")
	}
	if rec.Leakage != nil {
		parts = append(parts, fmt.Sprintf("leakage_enforced=%t leakage_proven=%t", rec.Leakage.Enforced, rec.Leakage.Proven))
		if strings.TrimSpace(rec.Leakage.Status) != "" {
			parts = append(parts, "leakage_status="+strings.TrimSpace(rec.Leakage.Status))
		}
		if strings.TrimSpace(rec.Leakage.Method) != "" {
			parts = append(parts, "leakage_method="+strings.TrimSpace(rec.Leakage.Method))
		}
	} else {
		parts = append(parts, "leakage=unspecified")
	}
	if strings.TrimSpace(rec.VerificationStatus) != "" {
		parts = append(parts, "verification="+strings.TrimSpace(rec.VerificationStatus))
	}
	return strings.Join(parts, " ")
}

// Latency is a latency distribution in milliseconds.
type Latency struct {
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	// AvgMS is the arithmetic mean. It is what Little's law needs; percentiles
	// alone cannot recover concurrency.
	AvgMS float64 `json:"avg_ms"`
}

// Source records where the model came from, so an artifact can be traced back
// to the exact report that produced it.
type Source struct {
	ReportName      string    `json:"report_name"`
	TargetURL       string    `json:"target_url"`
	LoadProfile     string    `json:"load_profile"`
	StartedAt       time.Time `json:"started_at"`
	EndedAt         time.Time `json:"ended_at"`
	DurationSeconds float64   `json:"duration_seconds"`
	Producer        string    `json:"producer"`
}

// Workload is the observed operating point the model was fitted to.
type Workload struct {
	RPS             float64 `json:"rps"`
	Concurrency     float64 `json:"concurrency"`
	ActiveUsers     int64   `json:"active_users"`
	DurationSeconds float64 `json:"duration_seconds"`
	// OpenLoop is true when the load generator enforced an arrival rate
	// instead of pacing a fixed number of virtual users.
	OpenLoop      bool    `json:"open_loop"`
	TotalRequests uint64  `json:"total_requests"`
	TotalErrors   uint64  `json:"total_errors"`
	ErrorRatePct  float64 `json:"error_rate_pct"`
}

// ServiceCurve is the fitted latency/capacity relation (legacy-compatible core).
type ServiceCurve struct {
	// Baseline is the latency distribution measured at the observed load.
	Baseline Latency `json:"baseline_latency"`
	// CapacityRPS is a legacy point estimate (kept for compatibility).
	// v2 consumers should prefer CapacityAssessment for sustainable capacity.
	CapacityRPS                 float64 `json:"capacity_rps"`
	CapacityLowRPS              float64 `json:"capacity_low_rps"`
	CapacityHighRPS             float64 `json:"capacity_high_rps"`
	CapacityRelativeUncertainty float64 `json:"capacity_relative_uncertainty"`
	// ReferenceUtilization is the utilisation the fitted run operated at.
	ReferenceUtilization float64 `json:"reference_utilization"`
	// DegradationShape names the approximation used to amplify latency.
	DegradationShape string `json:"degradation_shape"`
	// QueueScaleMS is L0 from the M/M/1 tail model (p50 / ln 2).
	QueueScaleMS float64 `json:"queue_scale_ms"`
}

// Calibration explains how the model was derived.
type Calibration struct {
	Method      string    `json:"method"`
	FittedAt    time.Time `json:"fitted_at"`
	TargetP99MS float64   `json:"target_p99_ms"`
	Notes       []string  `json:"notes"`
}

// Model is the complete digital twin. It is JSON-serializable and versioned.
type Model struct {
	SchemaVersion string       `json:"schema_version"`
	Source        Source       `json:"source"`
	Workload      Workload     `json:"workload"`
	Curve         ServiceCurve `json:"service_curve"`
	// Legacy confidence label for backward compatibility.
	Confidence Confidence `json:"confidence"`
	// Evidence-based confidence (P0).
	ConfidenceV2 *ConfidenceAssessment `json:"confidence_assessment,omitempty"`
	// Observed vs sustainable capacity with uncertainty/insufficiency (P0).
	Capacity *CapacityAssessment `json:"capacity_assessment,omitempty"`
	// Model versioning/parameters/assumptions/validation metadata (P1 foundation).
	ModelInfo *ModelVersion `json:"model_info,omitempty"`
	// Optional resource monitoring evidence (host/run-provided or derived) with
	// explicit unavailable/insufficient labeling. Never fabricated.
	ResourceEvidence *ResourceAvailability `json:"resource_evidence,omitempty"`
	Calibration      Calibration           `json:"calibration"`
}

// FitOptions controls the fit.
type FitOptions struct {
	// TargetP99MS is the latency objective used to describe capacity headroom
	// and to seed scenario SLAs. Zero selects the documented default.
	TargetP99MS float64
	// Producer names the tool that created the model. Empty means "sift".
	Producer string
}

// Validate reports whether the model is internally consistent enough to simulate.
// Supports v2 and legacy v1 artifacts (v1 is normalized in-memory).
func (m Model) Validate() error {
	if m.SchemaVersion == "" {
		return fmt.Errorf("model schema version is required")
	}
	if m.SchemaVersion != SchemaVersion && m.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unsupported model schema %q (want %q or %q)", m.SchemaVersion, SchemaVersion, SchemaVersionV1)
	}
	c := m.Curve
	if !finite(c.CapacityRPS) || c.CapacityRPS <= 0 {
		return fmt.Errorf("capacity must be a positive finite number, got %v", c.CapacityRPS)
	}
	if c.CapacityLowRPS <= 0 || c.CapacityLowRPS > c.CapacityRPS || c.CapacityHighRPS < c.CapacityRPS {
		return fmt.Errorf("capacity bounds are inconsistent (low=%v point=%v high=%v)", c.CapacityLowRPS, c.CapacityRPS, c.CapacityHighRPS)
	}
	if !finite(c.ReferenceUtilization) || c.ReferenceUtilization <= 0 || c.ReferenceUtilization >= 1 {
		return fmt.Errorf("reference utilisation must be in (0,1), got %v", c.ReferenceUtilization)
	}
	b := c.Baseline
	if b.P50MS <= 0 || b.P95MS <= 0 || b.P99MS <= 0 || b.AvgMS <= 0 {
		return fmt.Errorf("baseline latencies must all be positive (p50=%v p95=%v p99=%v avg=%v)", b.P50MS, b.P95MS, b.P99MS, b.AvgMS)
	}
	if b.P95MS < b.P50MS || b.P99MS < b.P95MS {
		return fmt.Errorf("baseline latencies are not monotonic (p50=%v p95=%v p99=%v)", b.P50MS, b.P95MS, b.P99MS)
	}
	switch m.Confidence {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
	default:
		return fmt.Errorf("unknown confidence grade %q", m.Confidence)
	}
	if !finite(m.Workload.RPS) || m.Workload.RPS <= 0 {
		return fmt.Errorf("workload rps must be a positive finite number, got %v", m.Workload.RPS)
	}
	if m.Workload.ErrorRatePct < 0 || m.Workload.ErrorRatePct > 100 {
		return fmt.Errorf("workload error rate must be in [0,100]%%, got %v", m.Workload.ErrorRatePct)
	}
	if m.ConfidenceV2 != nil {
		if m.ConfidenceV2.Score < 0 || m.ConfidenceV2.Score > 100 {
			return fmt.Errorf("confidence score must be in [0,100], got %v", m.ConfidenceV2.Score)
		}
		switch m.ConfidenceV2.Level {
		case ConfidenceLowLabel, ConfidenceMediumLabel, ConfidenceHighLabel:
		default:
			return fmt.Errorf("unknown confidence level %q", m.ConfidenceV2.Level)
		}
		if m.ConfidenceV2.Level == ConfidenceHighLabel && !m.ConfidenceV2.Sufficient {
			return fmt.Errorf("confidence HIGH requires sufficient evidence")
		}
	}
	if m.Capacity != nil {
		switch m.Capacity.Status {
		case CapacitySufficient, CapacityInsufficient, CapacityDegraded:
		default:
			return fmt.Errorf("unknown capacity status %q", m.Capacity.Status)
		}
		if m.Capacity.ObservedIsMax {
			return fmt.Errorf("observed capacity must never be treated as maximum")
		}
		if m.Capacity.Status == CapacityInsufficient {
			if m.Capacity.SustainableRPS != nil {
				return fmt.Errorf("insufficient-data capacity must not fabricate sustainable_rps")
			}
		} else {
			if m.Capacity.SustainableRPS == nil || !finite(*m.Capacity.SustainableRPS) || *m.Capacity.SustainableRPS <= 0 {
				return fmt.Errorf("sufficient/degraded capacity requires positive sustainable_rps")
			}
			if m.Capacity.SustainableInterval != nil {
				iv := m.Capacity.SustainableInterval
				if !finite(iv.Low) || !finite(iv.High) || iv.Low <= 0 || iv.High < iv.Low {
					return fmt.Errorf("invalid sustainable capacity interval")
				}
			}
		}
	}
	return nil
}

// NormalizeModel upgrades legacy/partial models to v2 semantics in-memory.
func NormalizeModel(m Model) Model {
	if m.SchemaVersion == SchemaVersionV1 || m.SchemaVersion == "" {
		m.SchemaVersion = SchemaVersion
	}
	if m.ConfidenceV2 == nil {
		assess := legacyConfidenceAssessment(m)
		m.ConfidenceV2 = &assess
	}
	if m.Capacity == nil {
		assess := legacyCapacityAssessment(m)
		m.Capacity = &assess
	}
	if m.ModelInfo == nil {
		m.ModelInfo = &ModelVersion{Version: "twin-model/legacy-upgraded", Algorithm: "legacy-mm1-tail", BacktestStatus: "NOT_RUN", DriftStatus: "UNKNOWN"}
	}
	return m
}

// ValidateAndNormalize validates and returns a normalized v2-compatible model.
func ValidateAndNormalize(m Model) (Model, error) {
	n := NormalizeModel(m)
	if err := n.Validate(); err != nil {
		return Model{}, err
	}
	return n, nil
}
