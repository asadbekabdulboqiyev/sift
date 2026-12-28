package main

// cmd_run_options_test.go - the flag-to-scenario mapping helpers.
//
// These are small but silent when wrong: a --pre-warm that does not reach the
// scenario, or a --no-http2 that does not disable HTTP/2, changes what the
// load generator does without any error.

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func newRunOptions() *runOptions {
	return &runOptions{scenario: &config.Scenario{}}
}

func TestApplyRunPreWarm(t *testing.T) {
	o := newRunOptions()
	applyRunPreWarm(o)
	if o.scenario.PreWarm || o.scenario.PreWarmConnections != 0 {
		t.Fatal("without --pre-warm the scenario is untouched")
	}

	o = newRunOptions()
	o.preWarm = true
	applyRunPreWarm(o)
	if !o.scenario.PreWarm {
		t.Error("--pre-warm enables scenario.PreWarm")
	}
	if o.scenario.PreWarmConnections != 0 {
		t.Errorf("no --pre-warm-conns leaves the connection count at 0, got %d", o.scenario.PreWarmConnections)
	}

	o = newRunOptions()
	o.preWarm = true
	o.preWarmConns = 7
	applyRunPreWarm(o)
	if o.scenario.PreWarmConnections != 7 {
		t.Errorf("PreWarmConnections = %d, want 7", o.scenario.PreWarmConnections)
	}

	// Connections without --pre-warm must not turn pre-warming on.
	o = newRunOptions()
	o.preWarmConns = 7
	applyRunPreWarm(o)
	if o.scenario.PreWarm || o.scenario.PreWarmConnections != 0 {
		t.Error("--pre-warm-conns alone must not enable pre-warming")
	}
}

func TestApplyRunTransportOptions(t *testing.T) {
	o := newRunOptions()
	applyRunTransportOptions(o)
	if o.scenario.Profile.Http2 != nil {
		t.Errorf("without --no-http2 the profile stays nil (enabled), got %v", *o.scenario.Profile.Http2)
	}

	o = newRunOptions()
	o.noHTTP2 = true
	applyRunTransportOptions(o)
	if o.scenario.Profile.Http2 == nil {
		t.Fatal("--no-http2 must set the profile field")
	}
	if *o.scenario.Profile.Http2 {
		t.Error("--no-http2 must set it to false")
	}
}
