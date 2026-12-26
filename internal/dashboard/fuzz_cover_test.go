package dashboard

// fuzz_cover_test.go — coverage for the fuzz control plane (fuzz.go).
//
// The fuzz endpoint has no dry-run knob, so validation refusals run before any
// request and the one successful campaign runs against a loopback httptest
// server with a tiny mutation budget.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

func fuzzPost(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/fuzz/scan", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleFuzzScan(rec, req)
	return rec
}

func fuzzDecode(t *testing.T, rec *httptest.ResponseRecorder) FuzzScanResult {
	t.Helper()
	var out FuzzScanResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v\nbody: %s", err, rec.Body.String())
	}
	return out
}

func TestFuzzValidateFlags(t *testing.T) {
	tests := []struct {
		name      string
		req       FuzzScanRequest
		wantRPS   float64
		wantBudg  int64
		wantTO    time.Duration
		wantError string
	}{
		{
			name:     "defaults",
			req:      FuzzScanRequest{},
			wantRPS:  scanner.DefaultRPS,
			wantBudg: fuzzDefaultBudget,
			wantTO:   10 * time.Second,
		},
		{
			name:     "explicit values",
			req:      FuzzScanRequest{Rate: 50, Budget: 500, Timeout: 30},
			wantRPS:  50,
			wantBudg: 500,
			wantTO:   30 * time.Second,
		},
		{name: "rate low", req: FuzzScanRequest{Rate: 0.5}, wantError: "rate must be between"},
		{name: "rate high", req: FuzzScanRequest{Rate: 51}, wantError: "rate must be between"},
		{name: "budget low", req: FuzzScanRequest{Budget: -1}, wantError: "budget must be between"},
		{name: "budget high", req: FuzzScanRequest{Budget: 2001}, wantError: "budget must be between"},
		{name: "timeout low", req: FuzzScanRequest{Timeout: -1}, wantError: "timeout must be between"},
		{name: "timeout high", req: FuzzScanRequest{Timeout: 31}, wantError: "timeout must be between"},
		{name: "slow combination", req: FuzzScanRequest{Rate: 10, Budget: 2000}, wantError: "budget/rate is 200s"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rps, budget, timeout, err := fuzzValidateFlags(&tc.req)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rps != tc.wantRPS || budget != tc.wantBudg || timeout != tc.wantTO {
				t.Errorf("got %v/%d/%v, want %v/%d/%v",
					rps, budget, timeout, tc.wantRPS, tc.wantBudg, tc.wantTO)
			}
		})
	}
}

func TestFuzzValidatePaths(t *testing.T) {
	if got, err := fuzzValidatePaths(nil); err != nil || got != nil {
		t.Errorf("nil paths = %v, %v", got, err)
	}

	if _, err := fuzzValidatePaths(make([]string, fuzzMaxPaths+1)); err == nil ||
		!strings.Contains(err.Error(), "at most") {
		t.Errorf("too many paths err = %v", err)
	}

	got, err := fuzzValidatePaths([]string{"  ", "/a", "b", "https://evil.example/x", "/a", "/b/"})
	if err != nil {
		t.Fatalf("validate paths: %v", err)
	}
	want := []string{"/a", "/b", "/b/"}
	if len(got) != len(want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("paths = %v, want %v", got, want)
		}
	}
}

func TestFuzzScanDeniedRecordsAudit(t *testing.T) {
	s := owaspTestServer(t)

	rec := fuzzPost(t, s, `{"target":"http://169.254.169.254/","paths":["/a"]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("metadata target = %d, want 403\nbody: %s", rec.Code, rec.Body.String())
	}
	var deny struct {
		Denied bool   `json:"denied"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &deny); err != nil {
		t.Fatalf("decode deny: %v", err)
	}
	if !deny.Denied || !strings.Contains(deny.Reason, "169.254.169.254") {
		t.Errorf("deny = %+v", deny)
	}

	entries, err := authz.ReadAll(filepath.Join(os.Getenv("SIFT_HOME"), "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(entries) != 1 || entries[0].Allowed || entries[0].Action != authz.OpScan.String() {
		t.Errorf("audit entries = %+v", entries)
	}
}

func TestFuzzScanAuditUnavailableDeniesSafely(t *testing.T) {
	s := owaspTestServer(t)
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_AUDIT_LOG", filepath.Join(blocker, "audit.jsonl"))

	rec := fuzzPost(t, s, `{"target":"http://169.254.169.254/","paths":["/a"]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("deny with broken audit = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "audit log unavailable") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestFuzzScanPolicyError(t *testing.T) {
	s := owaspTestServer(t)
	if err := os.WriteFile(filepath.Join(os.Getenv("SIFT_HOME"), "authz.json"),
		[]byte(`{"mode":`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := fuzzPost(t, s, `{"target":"https://93.184.216.34/","paths":["/a"]}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt policy = %d, want 500", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "authorization policy error") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestFuzzScanAgainstLoopback(t *testing.T) {
	s := owaspTestServer(t)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rec := fuzzPost(t, s, `{
		"target":"`+srv.URL+`",
		"paths":["/a","b"],
		"mutations":5,
		"concurrency":2,
		"rate":50,
		"budget":100,
		"timeoutSec":5
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("fuzz scan = %d, want 200\nbody: %s", rec.Code, rec.Body.String())
	}
	res := fuzzDecode(t, rec)

	if !res.OK {
		t.Error("ok = false on a successful scan")
	}
	if len(res.Scope) != 1 || res.Scope[0] != "127.0.0.1" {
		t.Errorf("scope = %v, want [127.0.0.1]", res.Scope)
	}
	if hits.Load() == 0 {
		t.Error("fuzzer never contacted the loopback server")
	}
	if res.Gate.RequestsSent == 0 {
		t.Errorf("gate sent no requests: %+v", res.Gate)
	}
	// Sent/Refused include baseline and mutation probes, so totals must be
	// consistent with the gate's own accounting.
	if res.Sent == 0 {
		t.Error("fuzzer reported no probes sent")
	}
	if res.Sent > int(res.Gate.RequestsSent) {
		t.Errorf("sent = %d exceeds gate sent = %d", res.Sent, res.Gate.RequestsSent)
	}
	if res.Gate.RequestsRefused == 0 && res.Sent != int(res.Gate.RequestsSent) {
		t.Errorf("with no refusals, sent = %d but gate sent = %d", res.Sent, res.Gate.RequestsSent)
	}
}

func TestFuzzScanAllowAll(t *testing.T) {
	s := owaspTestServer(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rec := fuzzPost(t, s, `{
		"target":"`+srv.URL+`",
		"paths":["/a"],
		"allowAll":true,
		"mutations":2,
		"concurrency":1,
		"rate":50,
		"budget":50,
		"timeoutSec":5
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("allow-all fuzz = %d, want 200\nbody: %s", rec.Code, rec.Body.String())
	}
	res := fuzzDecode(t, rec)
	if len(res.Scope) != 1 || res.Scope[0] != "* (allow-all)" {
		t.Errorf("scope = %v, want the allow-all marker", res.Scope)
	}
}

func TestFuzzScanRefusedNotesAreExplained(t *testing.T) {
	s := owaspTestServer(t)

	// The scope names a different host, so the gate refuses every probe. The
	// fuzzer still finishes (nothing is sent) and the refusal is explained.
	rec := fuzzPost(t, s, `{
		"target":"http://127.0.0.1:9/",
		"paths":["/a"],
		"allow":["other.example"],
		"mutations":2,
		"concurrency":1,
		"rate":50,
		"budget":20,
		"timeoutSec":5
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("refused fuzz = %d, want 200\nbody: %s", rec.Code, rec.Body.String())
	}
	res := fuzzDecode(t, rec)
	if res.Gate.RequestsRefused == 0 || res.Gate.RefusedOutOfScope == 0 {
		t.Fatalf("gate refused nothing: %+v", res.Gate)
	}
	found := false
	for _, n := range res.Notes {
		if strings.Contains(n, "Gate refused") && strings.Contains(n, "out-of-scope") {
			found = true
		}
	}
	if !found {
		t.Errorf("refusals are not explained in the notes: %v", res.Notes)
	}
}
