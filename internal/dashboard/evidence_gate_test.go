package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvidenceGatePassFail(t *testing.T) {
	s := &Server{}
	body := []byte(`{"audit360":{"risk_level":"Low Risk","resilience_score":95},"pentest":{"critical":0,"high":0},"url":{"verdict":"SAFE"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Pass {
		t.Fatalf("expected pass: %+v", got)
	}
	if !got.OK {
		t.Fatalf("expected ok: %+v", got)
	}
	// Policy defaults are returned for CI visibility.
	if got.Policy.MaxAuditRisk != "Moderate Risk" {
		t.Fatalf("expected default max_audit_risk, got %+v", got.Policy)
	}
	if got.Policy.DisallowRiskyURL != true || got.Policy.MaxPentestHigh != 0 || got.Policy.MaxPentestCritical != 0 {
		t.Fatalf("unexpected policy defaults: %+v", got.Policy)
	}
	// Evaluated values summary.
	if !got.Summary.Audit360.Provided || got.Summary.Audit360.RiskLevel != "Low Risk" || got.Summary.Audit360.ResilienceScore != 95 {
		t.Fatalf("unexpected audit summary: %+v", got.Summary.Audit360)
	}
	if !got.Summary.Pentest.Provided || got.Summary.Pentest.Source != "request" || got.Summary.Pentest.Critical != 0 || got.Summary.Pentest.High != 0 {
		t.Fatalf("unexpected pentest summary: %+v", got.Summary.Pentest)
	}
	if !got.Summary.URL.Provided || got.Summary.URL.Verdict != "SAFE" {
		t.Fatalf("unexpected url summary: %+v", got.Summary.URL)
	}

	body2 := []byte(`{"audit360":{"risk_level":"Critical Risk","resilience_score":20},"pentest":{"critical":1,"high":2},"url":{"verdict":"RISKY"}}`)
	req2 := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body2))
	w2 := httptest.NewRecorder()
	s.handleEvidenceGate(w2, req2)
	var got2 evidenceGateResponse
	_ = json.Unmarshal(w2.Body.Bytes(), &got2)
	if got2.Pass {
		t.Fatalf("expected fail: %+v", got2)
	}
	if len(got2.Reasons) == 0 {
		t.Fatalf("expected reasons: %+v", got2)
	}
	if got2.Summary.Pentest.Critical != 1 || got2.Summary.Pentest.High != 2 {
		t.Fatalf("expected pentest counts in summary: %+v", got2.Summary.Pentest)
	}
}

func TestEvidenceGatePentestNestedShapes(t *testing.T) {
	s := &Server{}
	cases := []struct {
		name string
		body string
	}{
		{
			name: "top_level",
			body: `{"pentest":{"critical":0,"high":1},"policy":{"max_pentest_high":0}}`,
		},
		{
			name: "summary_nested",
			body: `{"pentest":{"summary":{"critical":0,"high":1}},"policy":{"max_pentest_high":0}}`,
		},
		{
			name: "report_nested",
			body: `{"pentest":{"report":{"critical":0,"high":1}},"policy":{"max_pentest_high":0}}`,
		},
		{
			name: "report_summary_nested",
			body: `{"pentest":{"report":{"summary":{"critical":0,"high":1}}},"policy":{"max_pentest_high":0}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader([]byte(tc.body)))
			w := httptest.NewRecorder()
			s.handleEvidenceGate(w, req)
			if w.Code != 200 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			var got evidenceGateResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Pass {
				t.Fatalf("expected fail for nested high finding: %+v", got)
			}
			if got.Summary.Pentest.High != 1 || got.Summary.Pentest.Critical != 0 {
				t.Fatalf("expected extracted counts critical=0 high=1, got %+v", got.Summary.Pentest)
			}
			found := false
			for _, r := range got.Reasons {
				if r == "pentest high findings exceed policy" {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected high exceed reason, got %+v", got.Reasons)
			}
		})
	}
}

func TestEvidenceGatePentestNestedCritical(t *testing.T) {
	s := &Server{}
	body := []byte(`{"pentest":{"report":{"summary":{"critical":2,"high":0}}}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pass {
		t.Fatalf("expected fail: %+v", got)
	}
	if got.Summary.Pentest.Critical != 2 {
		t.Fatalf("expected critical=2, got %+v", got.Summary.Pentest)
	}
}

func TestEvidenceGateAudit360RobustFields(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := &Server{}
	cases := []struct {
		name      string
		audit     string
		wantScore int
		wantRisk  string
	}{
		{name: "canonical", audit: `{"risk_level":"Low Risk","resilience_score":91}`, wantScore: 91, wantRisk: "Low Risk"},
		{name: "score_alias", audit: `{"risk":"Moderate Risk","score":70}`, wantScore: 70, wantRisk: "Moderate Risk"},
		{name: "nested_scores", audit: `{"risk_level":"Low Risk","scores":{"overall":88}}`, wantScore: 88, wantRisk: "Low Risk"},
		{name: "nested_report", audit: `{"report":{"risk_level":"Low Risk","resilience_score":93}}`, wantScore: 93, wantRisk: "Low Risk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"audit360":` + tc.audit + `,"policy":{"max_audit_risk":"Moderate Risk","min_audit_score":50}}`)
			req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
			w := httptest.NewRecorder()
			s.handleEvidenceGate(w, req)
			if w.Code != 200 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			var got evidenceGateResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !got.Pass {
				t.Fatalf("expected pass: reasons=%v summary=%+v", got.Reasons, got.Summary.Audit360)
			}
			if got.Summary.Audit360.ResilienceScore != tc.wantScore || got.Summary.Audit360.RiskLevel != tc.wantRisk {
				t.Fatalf("unexpected audit summary: %+v", got.Summary.Audit360)
			}
		})
	}
}

func TestEvidenceGatePolicyDefaultsAndInvalidValues(t *testing.T) {
	s := &Server{}
	// invalid/garbage policy values should not panic and should fall back safely.
	body := []byte(`{
		"audit360":{"risk_level":"Low Risk","resilience_score":90},
		"pentest":{"critical":0,"high":0},
		"policy":{
			"max_audit_risk":"banana",
			"min_audit_score":"80",
			"max_pentest_high":-5,
			"max_pentest_critical":"2",
			"disallow_risky_url":false
		}
	}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	// invalid max_audit_risk falls back to default
	if got.Policy.MaxAuditRisk != "Moderate Risk" {
		t.Fatalf("expected default risk, got %q", got.Policy.MaxAuditRisk)
	}
	// string number accepted
	if got.Policy.MinAuditScore != 80 {
		t.Fatalf("expected min_audit_score 80, got %d", got.Policy.MinAuditScore)
	}
	// negative clamped to 0
	if got.Policy.MaxPentestHigh != 0 {
		t.Fatalf("expected clamped max_pentest_high 0, got %d", got.Policy.MaxPentestHigh)
	}
	// string number accepted
	if got.Policy.MaxPentestCritical != 2 {
		t.Fatalf("expected max_pentest_critical 2, got %d", got.Policy.MaxPentestCritical)
	}
	if got.Policy.DisallowRiskyURL != false {
		t.Fatalf("expected disallow_risky_url false")
	}
	if !got.Pass {
		t.Fatalf("expected pass: reasons=%v", got.Reasons)
	}
}

func TestEvidenceGateInvalidPolicyDisallowRiskyURLFalse(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := &Server{}
	body := []byte(`{"url":{"verdict":"RISKY"},"pentest":{"critical":0,"high":0},"policy":{"disallow_risky_url":false}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Pass {
		t.Fatalf("expected pass when risky url allowed by policy: %+v", got)
	}
	if got.Summary.URL.Verdict != "RISKY" {
		t.Fatalf("expected verdict in summary: %+v", got.Summary.URL)
	}
}

func TestEvidenceGateMissingAuditScoreFailsWhenMinSet(t *testing.T) {
	s := &Server{}
	body := []byte(`{"audit360":{"risk_level":"Low Risk"},"policy":{"min_audit_score":50}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pass {
		t.Fatalf("expected fail when score missing but min set: %+v", got)
	}
}

func TestEvidenceGateMethodNotAllowed(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/evidence/gate", nil)
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d", w.Code)
	}
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || got.Pass {
		t.Fatalf("expected not ok/fail: %+v", got)
	}
	if got.Policy.MaxAuditRisk != "Moderate Risk" {
		t.Fatalf("expected default policy in error response: %+v", got.Policy)
	}
}

func TestEvidenceGateInvalidJSON(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader([]byte("{")))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK {
		t.Fatalf("expected ok=false: %+v", got)
	}
	if got.Policy.DisallowRiskyURL != true {
		t.Fatalf("expected default policy: %+v", got.Policy)
	}
}

func TestEvidenceGateMissingRiskLevelFails(t *testing.T) {
	s := &Server{}
	body := []byte(`{"audit360":{"resilience_score":90}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pass {
		t.Fatalf("expected fail when risk level missing: %+v", got)
	}
}

func TestEvidenceGatePresetStrict(t *testing.T) {
	s := &Server{}
	body := []byte(`{"preset":"strict","audit360":{"risk_level":"Moderate Risk","resilience_score":85},"pentest":{"critical":0,"high":0},"url":{"verdict":"SAFE"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pass {
		t.Fatalf("strict preset should fail moderate/85: %+v", got)
	}
	if got.Policy.MaxAuditRisk != "Low Risk" {
		t.Fatalf("policy not strict: %+v", got.Policy)
	}
}

func TestEvidenceGateHistoryEmpty(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/evidence/gate/history", nil)
	w := httptest.NewRecorder()
	s.handleEvidenceGateHistory(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["ok"] != true {
		t.Fatalf("expected ok=true: %+v", got)
	}
}

func TestEvidenceGateHistoryAfterEval(t *testing.T) {
	s := &Server{}
	body := []byte(`{"preset":"balanced","audit360":{"risk_level":"Low Risk","resilience_score":95},"pentest":{"critical":0,"high":0},"url":{"verdict":"SAFE"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleEvidenceGate(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	req2 := httptest.NewRequest(http.MethodGet, "/api/evidence/gate/history", nil)
	w2 := httptest.NewRecorder()
	s.handleEvidenceGateHistory(w2, req2)
	if w2.Code != 200 {
		t.Fatalf("status=%d body=%s", w2.Code, w2.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w2.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["ok"] != true {
		t.Fatalf("expected ok=true: %+v", got)
	}
	count, _ := got["count"].(float64)
	if count < 1 {
		t.Fatalf("expected at least 1 history record, got %v", count)
	}
}
