package alertwire

// alertwire_test.go - the event mapping must stay stable: SOC routing keys on
// Kind and Severity.

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/alerting"
	"github.com/asadbekabdulboqiyev/sift/internal/drift"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
)

func TestCircuitEventMapping(t *testing.T) {
	stop := CircuitEvent(true, "db outage")
	if stop.Kind != alerting.KindCircuit || stop.Severity != alerting.SeverityCritical {
		t.Fatalf("stop event = %+v", stop)
	}
	if stop.Fields["reason"] != "db outage" || stop.Fields["latch"] != "stopped" {
		t.Fatalf("stop fields = %v", stop.Fields)
	}
	// An empty reason is defaulted, never rendered as an empty message.
	if got := CircuitEvent(true, ""); got.Fields["reason"] != "emergency stop" {
		t.Fatalf("default reason = %q", got.Fields["reason"])
	}
	reset := CircuitEvent(false, "")
	if reset.Kind != alerting.KindCircuit || reset.Severity != alerting.SeverityInfo || reset.Fields["latch"] != "clear" {
		t.Fatalf("reset event = %+v", reset)
	}
}

func TestQuorumEventMapping(t *testing.T) {
	req := quorum.Request{ID: "r1", TenantID: "acme", Action: quorum.ActionProductionPentest, Resource: "api.acme.example", Threshold: 2, State: quorum.StatePending}
	opened := QuorumEvent(quorum.Event{Kind: quorum.EventRequested, Request: req})
	if opened.Kind != alerting.KindQuorum || opened.Severity != alerting.SeverityInfo {
		t.Fatalf("request event = %+v", opened)
	}

	ap := quorum.Approval{Officer: "alice"}
	partial := req
	partial.Approvals = []quorum.Approval{ap}
	ev := QuorumEvent(quorum.Event{Kind: quorum.EventApproved, Request: partial, Approval: &ap})
	if ev.Severity != alerting.SeverityInfo || ev.Fields["officer"] != "alice" {
		t.Fatalf("partial approval = %+v", ev)
	}

	final := partial
	final.State = quorum.StateApproved
	ev = QuorumEvent(quorum.Event{Kind: quorum.EventApproved, Request: final, Approval: &ap})
	if ev.Severity != alerting.SeverityWarning {
		t.Fatalf("final approval severity = %q, want warning", ev.Severity)
	}
}

func TestDriftEventMapping(t *testing.T) {
	high := DriftEvent(drift.Alert{Kind: drift.KindNewPort, Severity: "high", Detail: "8443/tcp"})
	if high.Kind != alerting.KindDrift || high.Severity != alerting.SeverityWarning {
		t.Fatalf("high drift = %+v", high)
	}
	crit := DriftEvent(drift.Alert{Kind: drift.KindNewCVE, Severity: "critical", Detail: "CVE-2026-0001"})
	if crit.Severity != alerting.SeverityCritical || crit.Fields["detail"] != "CVE-2026-0001" {
		t.Fatalf("critical drift = %+v", crit)
	}
	// With no dispatcher configured the emitter still succeeds: delivery is
	// best-effort and must never fail the scan that produced the alerts.
	if err := DriftEmitter().Emit(t.Context(), []drift.Alert{{Kind: drift.KindNewEndpoint, Severity: "high"}}); err != nil {
		t.Fatalf("Emit without dispatcher: %v", err)
	}
}
