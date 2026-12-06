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
	if w.Code != 200 { t.Fatalf("status=%d body=%s", w.Code, w.Body.String()) }
	var got evidenceGateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil { t.Fatal(err) }
	if !got.Pass { t.Fatalf("expected pass: %+v", got) }

	body2 := []byte(`{"audit360":{"risk_level":"Critical Risk","resilience_score":20},"pentest":{"critical":1,"high":2},"url":{"verdict":"RISKY"}}`)
	req2 := httptest.NewRequest(http.MethodPost, "/api/evidence/gate", bytes.NewReader(body2))
	w2 := httptest.NewRecorder()
	s.handleEvidenceGate(w2, req2)
	var got2 evidenceGateResponse
	_ = json.Unmarshal(w2.Body.Bytes(), &got2)
	if got2.Pass { t.Fatalf("expected fail: %+v", got2) }
	if len(got2.Reasons) == 0 { t.Fatalf("expected reasons: %+v", got2) }
}
