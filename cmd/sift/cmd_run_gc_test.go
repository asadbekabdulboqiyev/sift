package main

// cmd_run_gc_test.go - the load-run GC tuning is applied, bounded and
// restored, and an explicit operator setting is never overridden.

import (
	"runtime/debug"
	"testing"
)

// currentGCPercent reads the setting without leaving it changed (SetGCPercent
// returns the previous value; -1 disables collection only for the read).
func currentGCPercent() int {
	cur := debug.SetGCPercent(-1)
	debug.SetGCPercent(cur)
	return cur
}

func TestTuneGCForLoadRunRaisesAndRestores(t *testing.T) {
	t.Setenv("GOGC", "")
	t.Setenv("GOMEMLIMIT", "")
	prev := debug.SetGCPercent(100)
	defer debug.SetGCPercent(prev)

	restore := tuneGCForLoadRun()
	if got := currentGCPercent(); got != loadRunGCPercent {
		t.Fatalf("during the run GC percent = %d, want %d", got, loadRunGCPercent)
	}
	restore()
	if got := currentGCPercent(); got != 100 {
		t.Fatalf("after restore GC percent = %d, want the previous 100", got)
	}
}

func TestTuneGCForLoadRunRespectsTheOperator(t *testing.T) {
	t.Setenv("GOGC", "150")
	t.Setenv("GOMEMLIMIT", "")
	prev := debug.SetGCPercent(100)
	defer debug.SetGCPercent(prev)

	restore := tuneGCForLoadRun()
	if got := currentGCPercent(); got != 100 {
		t.Fatalf("an explicit GOGC was overridden: GC percent = %d", got)
	}
	restore()
}
