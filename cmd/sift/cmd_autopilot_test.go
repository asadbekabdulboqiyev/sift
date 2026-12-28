package main

// cmd_autopilot_test.go - the CLI rendering helpers and the dry-run path.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/autopilot"
)

func TestAutopilotGrade(t *testing.T) {
	tl := &autopilot.Timeline{}
	if got := autopilotGrade(tl); got != "A" {
		t.Fatalf("empty timeline grade = %s", got)
	}
	tl.Events = []autopilot.Event{{Phase: autopilot.PhaseVirtualPatch, Status: "FAIL"}}
	if got := autopilotGrade(tl); got != "B" {
		t.Fatalf("degraded grade = %s", got)
	}
	tl.Events = append(tl.Events, autopilot.Event{Phase: autopilot.PhaseDiscover, Status: "FAIL"})
	if got := autopilotGrade(tl); got != "F" {
		t.Fatalf("failed discovery grade = %s", got)
	}
}

func TestRenderAutopilotTimeline(t *testing.T) {
	tl := &autopilot.Timeline{
		Target: "https://bank.example", Repo: "/repo", Outcome: "degraded",
		Findings: 2, Confirmed: 1, Patched: 1, Attestation: "att.json",
		Events: []autopilot.Event{
			{Seq: 1, Phase: autopilot.PhaseDiscover, Status: "OK", Detail: "2 finding(s)"},
			{Seq: 2, Phase: autopilot.PhaseVirtualPatch, Status: "FAIL", FindingID: "F-1", Detail: "shield unreachable"},
		},
	}
	var buf bytes.Buffer
	renderAutopilotTimeline(&buf, tl)
	out := buf.String()
	for _, want := range []string{"Autopilot war-room", "https://bank.example", "repo: /repo", "#1 ", "discover", "virtual-patch", "FAIL", "shield unreachable", "F-1", "OUTCOME: degraded", "ATTESTATION: att.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	// A nil timeline renders nothing rather than panicking.
	buf.Reset()
	renderAutopilotTimeline(&buf, nil)
	if buf.Len() != 0 {
		t.Fatalf("nil timeline rendered %q", buf.String())
	}
}

func TestInprocAutopilotHelpAndDryRun(t *testing.T) {
	scanCLIHome(t)
	res := runCLIInProcess(t, "autopilot", "--help")
	if res.code != 0 || !strings.Contains(res.stderr, "Sift autopilot") {
		t.Fatalf("help: exit %d, stderr %s", res.code, res.stderr)
	}

	out := t.TempDir()
	res = runCLIInProcess(t, "autopilot", "--target", "http://127.0.0.1:1/", "--dry-run", "--out", out)
	if res.code != 0 {
		t.Fatalf("dry-run exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "Autopilot war-room") || !strings.Contains(res.stdout, "dry-run") {
		t.Fatalf("dry-run output:\n%s", res.stdout)
	}
	if _, err := os.Stat(filepath.Join(out, "autopilot-timeline.json")); err != nil {
		t.Fatalf("timeline not written: %v", err)
	}

	// A missing --target is a usage error.
	if res := runCLIInProcess(t, "autopilot", "--dry-run"); res.code == 0 {
		t.Fatal("missing --target accepted")
	}
}

// TestAutopilotVirtualPatchUsesShieldReceipts proves the virtual patch no
// longer depends on the finding carrying an attacker address: the shield
// forensic receipts supply the clients seen on the finding's path.
func TestAutopilotVirtualPatchUsesShieldReceipts(t *testing.T) {
	t.Setenv("SIFT_SHIELD_ADMIN_TOKEN", "secret")
	var (
		mu          sync.Mutex
		banned      []string
		receiptsHit int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/shield/receipts":
			mu.Lock()
			receiptsHit++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"receipts":[` +
				`{"client":"203.0.113.9","path":"/login","rule":"sqli"},` +
				`{"client":"203.0.113.7","path":"/login","rule":"ssti"},` +
				`{"client":"198.51.100.1","path":"/other","rule":"xxe"}],"count":3}`))
		case "/api/shield/ban":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			banned = append(banned, body["client"])
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	patch := autopilotVirtualPatch(srv.URL)
	if err := patch(context.Background(), autopilot.Finding{ID: "F-1", URL: "https://bank.example/login"}); err != nil {
		t.Fatalf("patch: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), banned...)
	hits := receiptsHit
	mu.Unlock()
	if len(got) != 2 || got[0] != "203.0.113.9" || got[1] != "203.0.113.7" {
		t.Fatalf("banned = %v, want the two /login attackers newest first", got)
	}

	// A finding that already names its client never consults the receipts.
	if err := patch(context.Background(), autopilot.Finding{ID: "F-2", Client: "192.0.2.5"}); err != nil {
		t.Fatalf("patch with client: %v", err)
	}
	mu.Lock()
	hitsAfter := receiptsHit
	mu.Unlock()
	if hitsAfter != hits {
		t.Fatalf("receipts queried again for a finding that had a client (%d -> %d)", hits, hitsAfter)
	}

	// No receipt matches the path: an error, never a silent success.
	if err := patch(context.Background(), autopilot.Finding{ID: "F-3", URL: "https://bank.example/nothing"}); err == nil {
		t.Fatal("expected an error when no receipt matches")
	}
	// Neither a client nor a URL: an error too.
	if err := patch(context.Background(), autopilot.Finding{ID: "F-4"}); err == nil {
		t.Fatal("expected an error when the finding has no address and no URL")
	}
}
