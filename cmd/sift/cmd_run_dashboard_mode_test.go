package main

// cmd_run_dashboard_mode_test.go - `sift run --dashboard` exposes the same
// operating posture as the standalone sift-dashboard binary.

import "testing"

func TestRunDashboardModeFlag(t *testing.T) {
	if got := parseRunAuthFlags(t).dashMode; got != "banking" {
		t.Fatalf("default dashboard mode = %q, want the banking posture", got)
	}
	if got := parseRunAuthFlags(t, "--dashboard-mode", "standalone").dashMode; got != "standalone" {
		t.Fatalf("dashboard mode = %q, want standalone", got)
	}
}
