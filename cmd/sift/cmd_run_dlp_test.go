package main

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// TestDLPRequested pins the policy: raw CLI benchmarks are off by default, an
// explicit --test-dlp wins either way, and banking dashboard runs are on.
func TestDLPRequested(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		mode     string
		dashMode string
		want     bool
	}{
		{"raw benchmark is off", []string{"--url", "http://127.0.0.1:1"}, "cli", "banking", false},
		{"explicit on", []string{"--url", "http://127.0.0.1:1", "--test-dlp"}, "cli", "banking", true},
		{"explicit off beats the banking posture", []string{"--url", "http://127.0.0.1:1", "--test-dlp=false"}, "dashboard", "banking", false},
		{"banking dashboard is on", []string{"--url", "http://127.0.0.1:1"}, "dashboard", "banking", true},
		{"standalone dashboard is off", []string{"--url", "http://127.0.0.1:1"}, "dashboard", "standalone", false},
		{"explicit on in standalone", []string{"--url", "http://127.0.0.1:1", "--test-dlp"}, "dashboard", "standalone", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := &runOptions{}
			fs := newRunFlagSet(o)
			if err := fs.Parse(c.args); err != nil {
				t.Fatalf("parse %v: %v", c.args, err)
			}
			o.fs = fs
			o.mode = c.mode
			o.dashMode = c.dashMode
			if got := dlpRequested(o); got != c.want {
				t.Fatalf("dlpRequested = %v, want %v", got, c.want)
			}
		})
	}
}

// TestDLPSLA: a leak becomes a failing SLA entry carrying only masked forms;
// a clean watch adds nothing.
func TestDLPSLA(t *testing.T) {
	w := &bankdlp.Watch{}
	w.Inspect([]byte(`{"card":"4111 1111 1111 1111"}`))
	r := &report.Report{}
	if !dlpSLA(r, w) {
		t.Fatal("dlpSLA did not report the leak")
	}
	if len(r.SLA) != 1 {
		t.Fatalf("SLA entries = %d", len(r.SLA))
	}
	got := r.SLA[0]
	if got.Pass {
		t.Fatal("a leak produced a passing SLA entry")
	}
	if !strings.Contains(got.Actual, "pan x1") {
		t.Fatalf("actual = %q", got.Actual)
	}
	if strings.Contains(got.Actual, "4111111111111111") {
		t.Fatalf("actual carries raw digits: %q", got.Actual)
	}

	clean := &bankdlp.Watch{}
	clean.Inspect([]byte("nothing here"))
	r2 := &report.Report{}
	if dlpSLA(r2, clean) {
		t.Fatal("a clean watch was reported as a leak")
	}
	if len(r2.SLA) != 0 {
		t.Fatalf("clean watch added SLA entries: %v", r2.SLA)
	}
}
