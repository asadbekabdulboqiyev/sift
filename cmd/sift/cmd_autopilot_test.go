package main

// cmd_autopilot_test.go - the CLI rendering helpers and the dry-run path.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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
