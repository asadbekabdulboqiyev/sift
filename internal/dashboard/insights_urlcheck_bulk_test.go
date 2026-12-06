package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInsightsURLCheckHandlers_Bulk(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/insights/url-check", s.handleInsightsURLCheck)
	mux.HandleFunc("/api/insights/url-check/sign", s.handleInsightsURLCheckSign)
	mux.HandleFunc("/api/insights/url-check/verify", s.handleInsightsURLCheckVerify)
	mux.HandleFunc("/api/insights/url-check/verdict", s.handleInsightsURLCheckVerdictGet)
	mux.HandleFunc("/api/insights/system-check", s.handleInsightsSystemCheck)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	t.Run("method_0", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/insights/url-check/sign", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_1", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/insights/url-check/verify", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_2", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/insights/url-check/verdict", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_3", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/insights/system-check", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		// handler may accept POST or reject; either is fine as long as it doesn't crash
		if rr.Code == 0 {
			t.Fatalf("no response code")
		}
	})
	t.Run("method_4", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/insights/url-check", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_5", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/insights/url-check/sign", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_6", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/insights/url-check/verify", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("method_7", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/insights/url-check/verdict", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("badjson_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("badjson_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("{"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("badjson_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_sign_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("{}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{\"url\":\"\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_sign_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("{\"url\":\"\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{\"url\":\"   \"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_sign_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("{\"url\":\"   \"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{\"input\":\"\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("missing_url_sign_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("{\"input\":\"\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=missing", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=../../etc/passwd", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_4", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=%00", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verdict_id_5", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=abc123", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	// sign once, then tamper many fields
	signReq := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+ts.URL+`"}`))
	signRR := httptest.NewRecorder()
	mux.ServeHTTP(signRR, signReq)
	if signRR.Code != http.StatusOK {
		t.Fatalf("sign code=%d body=%s", signRR.Code, signRR.Body.String())
	}
	var signed map[string]any
	if err := json.Unmarshal(signRR.Body.Bytes(), &signed); err != nil {
		t.Fatal(err)
	}
	sv, _ := signed["signed_verdict"].(map[string]any)
	if sv == nil {
		t.Fatalf("missing signed_verdict: %v", signed)
	}
	t.Run("tamper_0_verdict", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["verdict"] = "SAFE"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_1_verdict", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["verdict"] = "CAUTION"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_2_risk_level", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["risk_level"] = "LOW"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_3_risk_score", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["risk_score"] = 0
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_4_host", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["host"] = "google.com"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_5_normalized_url", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["normalized_url"] = "https://google.com"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_6_final_url", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["final_url"] = "https://google.com"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_7_summary", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["summary"] = "safe"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_8_simple_summary", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["simple_summary"] = "safe"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_9_impersonated_brand", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["impersonated_brand"] = "Google"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_10_official_domain", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["official_domain"] = "google.com"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_11_checks_digest", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["checks_digest"] = "00"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_12_signature", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["signature"] = "00"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_13_public_key_hex", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["public_key_hex"] = "00"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_14_kind", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["kind"] = "bad"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_15_verdict_id", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["verdict_id"] = "bad"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_16_issued_at", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["issued_at"] = "2020-01-01T00:00:00Z"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("tamper_17_version", func(t *testing.T) {
		m := map[string]any{}
		for k, vv := range sv {
			m[k] = vv
		}
		m["version"] = "2"
		raw, _ := json.Marshal(m)
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(raw)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] == true {
			t.Fatalf("tamper should fail: %v", got)
		}
	})
	t.Run("roundtrip_0", func(t *testing.T) {
		url := ts.URL + "/p0?q=0"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_1", func(t *testing.T) {
		url := ts.URL + "/p1?q=1"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_2", func(t *testing.T) {
		url := ts.URL + "/p2?q=2"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_3", func(t *testing.T) {
		url := ts.URL + "/p3?q=3"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_4", func(t *testing.T) {
		url := ts.URL + "/p4?q=4"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_5", func(t *testing.T) {
		url := ts.URL + "/p5?q=5"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_6", func(t *testing.T) {
		url := ts.URL + "/p6?q=6"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_7", func(t *testing.T) {
		url := ts.URL + "/p7?q=7"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_8", func(t *testing.T) {
		url := ts.URL + "/p8?q=8"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_9", func(t *testing.T) {
		url := ts.URL + "/p9?q=9"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_10", func(t *testing.T) {
		url := ts.URL + "/p10?q=10"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_11", func(t *testing.T) {
		url := ts.URL + "/p11?q=11"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_12", func(t *testing.T) {
		url := ts.URL + "/p12?q=12"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_13", func(t *testing.T) {
		url := ts.URL + "/p13?q=13"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_14", func(t *testing.T) {
		url := ts.URL + "/p14?q=14"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_15", func(t *testing.T) {
		url := ts.URL + "/p15?q=15"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_16", func(t *testing.T) {
		url := ts.URL + "/p16?q=16"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_17", func(t *testing.T) {
		url := ts.URL + "/p17?q=17"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_18", func(t *testing.T) {
		url := ts.URL + "/p18?q=18"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_19", func(t *testing.T) {
		url := ts.URL + "/p19?q=19"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_20", func(t *testing.T) {
		url := ts.URL + "/p20?q=20"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_21", func(t *testing.T) {
		url := ts.URL + "/p21?q=21"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_22", func(t *testing.T) {
		url := ts.URL + "/p22?q=22"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_23", func(t *testing.T) {
		url := ts.URL + "/p23?q=23"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_24", func(t *testing.T) {
		url := ts.URL + "/p24?q=24"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_25", func(t *testing.T) {
		url := ts.URL + "/p25?q=25"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_26", func(t *testing.T) {
		url := ts.URL + "/p26?q=26"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_27", func(t *testing.T) {
		url := ts.URL + "/p27?q=27"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_28", func(t *testing.T) {
		url := ts.URL + "/p28?q=28"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("roundtrip_29", func(t *testing.T) {
		url := ts.URL + "/p29?q=29"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed["ok"] != true {
			t.Fatalf("sign not ok: %v", signed)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("verify code=%d body=%s", rr2.Code, rr2.Body.String())
		}
		var vr map[string]any
		if err := json.Unmarshal(rr2.Body.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr["ok"] != true {
			t.Fatalf("verify failed: %v", vr)
		}
	})
	t.Run("system_check_ok", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/system-check", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
}

func TestInsightsURLCheckHandlers_MoreInvalids(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/insights/url-check", s.handleInsightsURLCheck)
	mux.HandleFunc("/api/insights/url-check/sign", s.handleInsightsURLCheckSign)
	mux.HandleFunc("/api/insights/url-check/verify", s.handleInsightsURLCheckVerify)
	mux.HandleFunc("/api/insights/url-check/verdict", s.handleInsightsURLCheckVerdictGet)
	mux.HandleFunc("/api/insights/system-check", s.handleInsightsSystemCheck)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer ts.Close()
	t.Run("bad_body_urlcheck_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader(""))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(""))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_urlcheck_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("null"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("null"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_urlcheck_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("[]"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("[]"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_urlcheck_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("\"string\""))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("\"string\""))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_urlcheck_4", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("123"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_4", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("123"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_urlcheck_5", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("true"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_body_sign_5", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader("true"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("bad_verify_0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("bad_verify_1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("null"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("bad_verify_2", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("[]"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("bad_verify_3", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{\"kind\":\"wrong\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("bad_verify_4", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{\"kind\":\"Sift-url-verdict/v1\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("bad_verify_5", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{\"kind\":\"Sift-url-verdict/v1\",\"verdict_id\":\"x\"}"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		if rr.Code == http.StatusOK {
			var got map[string]any
			_ = json.Unmarshal(rr.Body.Bytes(), &got)
			if got["ok"] == true {
				t.Fatalf("should not verify: %v", got)
			}
		}
	})
	t.Run("sign_verify_path_0", func(t *testing.T) {
		url := ts.URL + "/case/0?n=0"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_1", func(t *testing.T) {
		url := ts.URL + "/case/1?n=1"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_2", func(t *testing.T) {
		url := ts.URL + "/case/2?n=2"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_3", func(t *testing.T) {
		url := ts.URL + "/case/3?n=3"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_4", func(t *testing.T) {
		url := ts.URL + "/case/4?n=4"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_5", func(t *testing.T) {
		url := ts.URL + "/case/5?n=5"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_6", func(t *testing.T) {
		url := ts.URL + "/case/6?n=6"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_7", func(t *testing.T) {
		url := ts.URL + "/case/7?n=7"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_8", func(t *testing.T) {
		url := ts.URL + "/case/8?n=8"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_9", func(t *testing.T) {
		url := ts.URL + "/case/9?n=9"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_10", func(t *testing.T) {
		url := ts.URL + "/case/10?n=10"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_11", func(t *testing.T) {
		url := ts.URL + "/case/11?n=11"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_12", func(t *testing.T) {
		url := ts.URL + "/case/12?n=12"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_13", func(t *testing.T) {
		url := ts.URL + "/case/13?n=13"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_14", func(t *testing.T) {
		url := ts.URL + "/case/14?n=14"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_15", func(t *testing.T) {
		url := ts.URL + "/case/15?n=15"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_16", func(t *testing.T) {
		url := ts.URL + "/case/16?n=16"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_17", func(t *testing.T) {
		url := ts.URL + "/case/17?n=17"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_18", func(t *testing.T) {
		url := ts.URL + "/case/18?n=18"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_19", func(t *testing.T) {
		url := ts.URL + "/case/19?n=19"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_20", func(t *testing.T) {
		url := ts.URL + "/case/20?n=20"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_21", func(t *testing.T) {
		url := ts.URL + "/case/21?n=21"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_22", func(t *testing.T) {
		url := ts.URL + "/case/22?n=22"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_23", func(t *testing.T) {
		url := ts.URL + "/case/23?n=23"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_24", func(t *testing.T) {
		url := ts.URL + "/case/24?n=24"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_25", func(t *testing.T) {
		url := ts.URL + "/case/25?n=25"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_26", func(t *testing.T) {
		url := ts.URL + "/case/26?n=26"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_27", func(t *testing.T) {
		url := ts.URL + "/case/27?n=27"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_28", func(t *testing.T) {
		url := ts.URL + "/case/28?n=28"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_29", func(t *testing.T) {
		url := ts.URL + "/case/29?n=29"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_30", func(t *testing.T) {
		url := ts.URL + "/case/30?n=30"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_31", func(t *testing.T) {
		url := ts.URL + "/case/31?n=31"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_32", func(t *testing.T) {
		url := ts.URL + "/case/32?n=32"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_33", func(t *testing.T) {
		url := ts.URL + "/case/33?n=33"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_34", func(t *testing.T) {
		url := ts.URL + "/case/34?n=34"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_35", func(t *testing.T) {
		url := ts.URL + "/case/35?n=35"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_36", func(t *testing.T) {
		url := ts.URL + "/case/36?n=36"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_37", func(t *testing.T) {
		url := ts.URL + "/case/37?n=37"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_38", func(t *testing.T) {
		url := ts.URL + "/case/38?n=38"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_39", func(t *testing.T) {
		url := ts.URL + "/case/39?n=39"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_40", func(t *testing.T) {
		url := ts.URL + "/case/40?n=40"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_41", func(t *testing.T) {
		url := ts.URL + "/case/41?n=41"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_42", func(t *testing.T) {
		url := ts.URL + "/case/42?n=42"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_43", func(t *testing.T) {
		url := ts.URL + "/case/43?n=43"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_44", func(t *testing.T) {
		url := ts.URL + "/case/44?n=44"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_45", func(t *testing.T) {
		url := ts.URL + "/case/45?n=45"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_46", func(t *testing.T) {
		url := ts.URL + "/case/46?n=46"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_47", func(t *testing.T) {
		url := ts.URL + "/case/47?n=47"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_48", func(t *testing.T) {
		url := ts.URL + "/case/48?n=48"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_49", func(t *testing.T) {
		url := ts.URL + "/case/49?n=49"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_50", func(t *testing.T) {
		url := ts.URL + "/case/50?n=50"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_51", func(t *testing.T) {
		url := ts.URL + "/case/51?n=51"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_52", func(t *testing.T) {
		url := ts.URL + "/case/52?n=52"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_53", func(t *testing.T) {
		url := ts.URL + "/case/53?n=53"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_54", func(t *testing.T) {
		url := ts.URL + "/case/54?n=54"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_55", func(t *testing.T) {
		url := ts.URL + "/case/55?n=55"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_56", func(t *testing.T) {
		url := ts.URL + "/case/56?n=56"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_57", func(t *testing.T) {
		url := ts.URL + "/case/57?n=57"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_58", func(t *testing.T) {
		url := ts.URL + "/case/58?n=58"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
	t.Run("sign_verify_path_59", func(t *testing.T) {
		url := ts.URL + "/case/59?n=59"
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+url+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("sign code=%d body=%s", rr.Code, rr.Body.String())
		}
		var signed map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		sv2, _ := json.Marshal(signed["signed_verdict"])
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv2)))
		rr2 := httptest.NewRecorder()
		mux.ServeHTTP(rr2, req2)
		var vr map[string]any
		_ = json.Unmarshal(rr2.Body.Bytes(), &vr)
		if vr["ok"] != true {
			t.Fatalf("verify failed: code=%d body=%s", rr2.Code, rr2.Body.String())
		}
	})
}

func TestInsightsURLCheckHistory(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/history", nil)
	w := httptest.NewRecorder()
	s.handleInsightsURLCheckHistory(w, req)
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
