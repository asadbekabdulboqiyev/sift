package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInsightsURLCheckHandlers(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := &Server{}
	mux := http.NewServeMux()
	// register just the handlers we need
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

	t.Run("urlcheck_method_not_allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("urlcheck_invalid_json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader("{"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("urlcheck_missing_url", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader(`{"url":""}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("urlcheck_local_safeish", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check", strings.NewReader(`{"url":"`+ts.URL+`"}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["verdict"] == nil || got["risk_score"] == nil {
			t.Fatalf("missing fields: %v", got)
		}
	})

	t.Run("sign_and_verify_roundtrip", func(t *testing.T) {
		// sign by URL
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{"url":"`+ts.URL+`"}`))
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
		sv, _ := json.Marshal(signed["signed_verdict"])
		// verify
		req2 := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader(string(sv)))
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
			t.Fatalf("verify not ok: %v", vr)
		}
		// get by id
		id, _ := signed["verify_id"].(string)
		req3 := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id="+id, nil)
		rr3 := httptest.NewRecorder()
		mux.ServeHTTP(rr3, req3)
		if rr3.Code != http.StatusOK {
			t.Fatalf("get code=%d body=%s", rr3.Code, rr3.Body.String())
		}
	})

	t.Run("verify_bad_json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/verify", strings.NewReader("{"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("sign_missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/insights/url-check/sign", strings.NewReader(`{}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("verdict_missing_id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("code=%d", rr.Code)
		}
	})
	t.Run("verdict_not_found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/url-check/verdict?id=nope", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
	})
	t.Run("system_check", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/insights/system-check", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] != true {
			t.Fatalf("expected ok true: %v", got)
		}
	})
}
