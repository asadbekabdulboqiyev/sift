package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

func TestHandleInsightsTwinFitRejectsZeroRequests(t *testing.T) {
	s := &Server{}
	body := map[string]any{
		"report": report.Report{
			Duration:      10 * time.Second,
			TotalRequests: 0,
			StartedAt:     time.Unix(100, 0).UTC(),
			EndedAt:       time.Unix(110, 0).UTC(),
		},
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/insights/twin/fit", bytes.NewReader(b))
	req.Host = "localhost"
	w := httptest.NewRecorder()
	s.handleInsightsTwinFit(w, req)
	if w.Code != 400 {
		t.Fatalf("status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestHandleInsightsTwinFitRejectsZeroDuration(t *testing.T) {
	s := &Server{}
	body := map[string]any{
		"report": report.Report{
			Duration:      0,
			TotalRequests: 10,
			StartedAt:     time.Unix(100, 0).UTC(),
			EndedAt:       time.Unix(100, 0).UTC(),
		},
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/insights/twin/fit", bytes.NewReader(b))
	req.Host = "localhost"
	w := httptest.NewRecorder()
	s.handleInsightsTwinFit(w, req)
	if w.Code != 400 {
		t.Fatalf("status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestHandleInsightsTwinFitRejectsInconsistentTiming(t *testing.T) {
	s := &Server{}
	body := map[string]any{
		"report": report.Report{
			Duration:      10 * time.Second,
			TotalRequests: 10,
			StartedAt:     time.Unix(110, 0).UTC(),
			EndedAt:       time.Unix(100, 0).UTC(), // before start
		},
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/insights/twin/fit", bytes.NewReader(b))
	req.Host = "localhost"
	w := httptest.NewRecorder()
	s.handleInsightsTwinFit(w, req)
	if w.Code != 400 {
		t.Fatalf("status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestHandleInsightsTwinSimulateRejectsInvalidBreachProb(t *testing.T) {
	s := &Server{}
	body := map[string]any{
		"model":               map[string]any{"schema_version": "x", "curve": map[string]any{"capacity_rps": 10}},
		"scenario":            "likely",
		"fail_on_breach_prob": 1.5,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/insights/twin/simulate", bytes.NewReader(b))
	req.Host = "localhost"
	w := httptest.NewRecorder()
	s.handleInsightsTwinSimulate(w, req)
	if w.Code != 400 {
		t.Fatalf("status=%d body=%s, want 400", w.Code, w.Body.String())
	}
}

func TestPentestCertifiableReportZeroTestedNotContradictory(t *testing.T) {
	res := PentestScanResult{
		Target: "https://example.com",
		Tested: 0,
		Total:  10,
		Score:  0,
		Grade:  "",
	}
	r := pentestCertifiableReport(res, time.Now().UTC(), 0)
	if r.Verdict != "NOT ASSESSED -- No categories tested" {
		t.Fatalf("verdict=%q", r.Verdict)
	}
	if r.Grade != "" || r.RiskScore != 0 {
		t.Fatalf("grade=%q score=%d, want empty/0", r.Grade, r.RiskScore)
	}
	if r.Critical != 0 || r.High != 0 || r.Medium != 0 || r.Low != 0 || r.InfoCount != 0 {
		t.Fatalf("counts not zero: %+v", r)
	}
}

// TestHandleInsightsTwinSimulateReportsModelTrust pins the honesty contract of
// a scenario response: the model's backtest verdict travels with the
// prediction, defaults to NOT_RUN when absent, and the note never calls the
// heuristic band a confidence interval.
func TestHandleInsightsTwinSimulateReportsModelTrust(t *testing.T) {
	cases := []struct {
		name       string
		modelInfo  map[string]any
		wantStatus string
		wantDrift  string
	}{
		{"absent validation", nil, "NOT_RUN", "UNKNOWN"},
		{"backtested", map[string]any{"backtest_status": "OK", "drift_status": "NONE"}, "OK", "NONE"},
		{"out of distribution", map[string]any{"backtest_status": "OOD", "drift_status": "DETECTED"}, "OOD", "DETECTED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{}
			model := map[string]any{"schema_version": "sift.twin/v2", "confidence": "medium",
				"workload": map[string]any{"rps": 5, "duration_seconds": 60, "total_requests": 300},
				"service_curve": map[string]any{
					"capacity_rps": 10, "capacity_low_rps": 9, "capacity_high_rps": 11,
					"reference_utilization": 0.5, "queue_scale_ms": 3,
					"baseline_latency": map[string]any{"p50_ms": 6, "p95_ms": 9, "p99_ms": 12, "avg_ms": 7},
				}}
			if tc.modelInfo != nil {
				model["model_info"] = tc.modelInfo
			}
			body := map[string]any{"model": model, "scenario": "likely"}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest(http.MethodPost, "/api/insights/twin/simulate", bytes.NewReader(b))
			req.Host = "localhost"
			w := httptest.NewRecorder()
			s.handleInsightsTwinSimulate(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s, want 200", w.Code, w.Body.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got := resp["backtest_status"]; got != tc.wantStatus {
				t.Errorf("backtest_status = %v, want %s", got, tc.wantStatus)
			}
			if got := resp["drift_status"]; got != tc.wantDrift {
				t.Errorf("drift_status = %v, want %s", got, tc.wantDrift)
			}
			note, _ := resp["note"].(string)
			if strings.Contains(note, "confidence intervals for planning") {
				t.Errorf("note still claims calibrated confidence intervals: %q", note)
			}
			if !strings.Contains(note, "not calibrated confidence intervals") {
				t.Errorf("note does not say the band is not calibrated: %q", note)
			}
		})
	}
}
