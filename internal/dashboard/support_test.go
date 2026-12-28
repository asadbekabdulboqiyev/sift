package dashboard

// support_test.go - the System Health & Support API handlers.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func supportHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	return home
}

func supportCall(t *testing.T, h http.HandlerFunc, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestSupportDiagnoseHandler(t *testing.T) {
	home := supportHome(t)
	corrupt := filepath.Join(home, "state.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	rec := supportCall(t, s.handleSupportDiagnose, http.MethodGet, "/api/support/diagnose")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}
	var got struct {
		Diagnoses []map[string]any `json:"diagnoses"`
		Repairs   []map[string]any `json:"repairs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("json: %v (%s)", err, rec.Body)
	}
	found := false
	for _, d := range got.Diagnoses {
		if d["id"] == "corrupt-state" {
			found = true
		}
	}
	if !found {
		t.Fatalf("corrupt-state not diagnosed: %s", rec.Body)
	}
	if len(got.Repairs) != 0 {
		t.Fatalf("a repair ran without auto_repair: %v", got.Repairs)
	}

	rec = supportCall(t, s.handleSupportDiagnose, http.MethodGet, "/api/support/diagnose?auto_repair=1")
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("auto repair did not run: %s", rec.Body)
	}
	if matches, _ := filepath.Glob(corrupt + ".corrupt-*"); len(matches) != 1 {
		t.Fatalf("corrupt file was not quarantined: %v", matches)
	}

	rec = supportCall(t, s.handleSupportDiagnose, http.MethodDelete, "/api/support/diagnose")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE status = %d", rec.Code)
	}
}

func TestSupportWatchdogHandler(t *testing.T) {
	home := supportHome(t)
	s := &Server{}
	// Missing log: an empty list, not an error.
	rec := supportCall(t, s.handleSupportWatchdog, http.MethodGet, "/api/support/watchdog")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("empty status = %d %s", rec.Code, rec.Body)
	}
	lines := `{"at":"2026-12-21T10:00:00Z","process":"dashboard","action":"restart","reason":"dead","restarts":1}
{"at":"2026-12-21T10:01:00Z","process":"worker","action":"give-up","reason":"budget","restarts":5}
`
	if err := os.WriteFile(filepath.Join(home, "watchdog-events.jsonl"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = supportCall(t, s.handleSupportWatchdog, http.MethodGet, "/api/support/watchdog")
	var got struct {
		Events []struct {
			Process string `json:"process"`
			Action  string `json:"action"`
		} `json:"events"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 2 || got.Events[0].Process != "worker" {
		t.Fatalf("events are not newest-first: %s", rec.Body)
	}
}

func TestSupportBundleHandler(t *testing.T) {
	home := supportHome(t)
	if err := os.WriteFile(filepath.Join(home, "authz.json"), []byte(`{"token":"super-secret-value","policy":"allow"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	rec := supportCall(t, s.handleSupportBundle, http.MethodGet, "/api/support/bundle")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/gzip" {
		t.Fatalf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "sift-support-") || !strings.Contains(cd, ".tar.gz") {
		t.Fatalf("content disposition = %q", cd)
	}

	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	entries := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(tr)
		entries[hdr.Name] = string(content)
	}
	if _, ok := entries["diagnostics.json"]; !ok {
		t.Fatalf("no diagnostics.json: %v", keysOf(entries))
	}
	authz, ok := entries["home/authz.json"]
	if !ok {
		t.Fatalf("authz.json not collected: %v", keysOf(entries))
	}
	if strings.Contains(authz, "super-secret-value") {
		t.Fatalf("a token leaked into the bundle: %s", authz)
	}
	if !strings.Contains(authz, "[REDACTED]") {
		t.Fatalf("the token was not redacted: %s", authz)
	}
	for name, content := range entries {
		if strings.Contains(content, "super-secret-value") {
			t.Fatalf("%s leaked the token", name)
		}
	}

	rec = supportCall(t, s.handleSupportBundle, http.MethodPost, "/api/support/bundle")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d", rec.Code)
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestSupportEndpointsThroughAuthMiddleware drives the three support routes
// through the Server's own routing table and the real Auth middleware (not the
// bare handlers): no or wrong credentials never reach a handler, and the valid
// bearer token reaches all three - including the gzip bundle download.
func TestSupportEndpointsThroughAuthMiddleware(t *testing.T) {
	home := supportHome(t)
	if err := os.WriteFile(filepath.Join(home, "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "watchdog-events.jsonl"),
		[]byte(`{"at":"2026-12-21T10:00:00Z","process":"dashboard","action":"restart","reason":"dead"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer()
	a := NewAuth(AuthConfig{BearerTokens: []string{"s3cret-token"}})
	defer a.Close()
	s.SetAuthMiddleware(a.Middleware)

	paths := []string{"/api/support/diagnose", "/api/support/bundle", "/api/support/watchdog"}
	for _, path := range paths {
		for name, header := range map[string]string{"no token": "", "wrong token": "Bearer nope"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s (%s) = %d, want 401", path, name, rec.Code)
			}
		}

		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer s3cret-token")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s (authenticated) = %d (%s), want 200", path, rec.Code, rec.Body)
		}
		switch path {
		case "/api/support/bundle":
			if ct := rec.Header().Get("Content-Type"); ct != "application/gzip" {
				t.Fatalf("bundle content type = %q", ct)
			}
			if _, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes())); err != nil {
				t.Fatalf("bundle is not gzip: %v", err)
			}
		case "/api/support/watchdog":
			if !strings.Contains(rec.Body.String(), `"count":1`) {
				t.Fatalf("watchdog events = %s", rec.Body)
			}
		case "/api/support/diagnose":
			if !strings.Contains(rec.Body.String(), "corrupt-state") {
				t.Fatalf("diagnose = %s", rec.Body)
			}
		}
	}
}
