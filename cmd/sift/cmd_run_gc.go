package main

// cmd_run_gc.go - garbage-collector tuning for load runs.
//
// A load generator allocates short-lived net/http garbage at 100k+ RPS; with
// the default GOGC=100 the collector runs constantly and measurably steals
// throughput from the very workload being measured (A/B on an Apple M2,
// 100 users, 5 s, median of 3 against the demo /health: 116,501 req/s at
// GOGC=100, 121,757 at GOGC=400, 125,388 with GC off). The run therefore
// executes with GOGC=400 - a bounded, conservative step that keeps memory
// collected - and the previous setting is restored on return.
//
// An explicit GOGC or GOMEMLIMIT from the operator always wins: their memory
// policy is a deployment decision, not ours.

import (
	"os"
	"runtime/debug"
)

// loadRunGCPercent is the collector target for the duration of a load run.
const loadRunGCPercent = 400

// tuneGCForLoadRun raises GOGC for the run and returns the restore function.
func tuneGCForLoadRun() (restore func()) {
	if os.Getenv("GOGC") != "" || os.Getenv("GOMEMLIMIT") != "" {
		return func() {}
	}
	prev := debug.SetGCPercent(loadRunGCPercent)
	return func() { debug.SetGCPercent(prev) }
}
