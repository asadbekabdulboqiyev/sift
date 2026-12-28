package quorum

// hooks_test.go - the optional event hooks (SOC alerting, audit trail).

import (
	"context"
	"sync"
	"testing"
)

func TestHooksSeeRequestsAndApprovals(t *testing.T) {
	a, b := newOfficer(t, "a"), newOfficer(t, "b")
	svc, _ := newService(t, 2, a, b)

	var mu sync.Mutex
	var events []Event
	svc.SetHooks(Hooks{OnEvent: func(ev Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}})

	req := mustRequest(t, svc, "acme", ActionProductionPentest, "api.acme.example")
	mustApprove(t, svc, "acme", req.ID, a)
	approved := mustApprove(t, svc, "acme", req.ID, b)

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 (request + two approvals)", len(events))
	}
	if events[0].Kind != EventRequested || events[0].Request.ID != req.ID {
		t.Fatalf("first event = %+v", events[0])
	}
	last := events[2]
	if last.Kind != EventApproved || last.Approval == nil || last.Approval.Officer != "b" {
		t.Fatalf("last event = %+v", last)
	}
	if last.Request.State != StateApproved {
		t.Fatalf("final request state = %q, want approved", last.Request.State)
	}
	if approved.State != StateApproved {
		t.Fatalf("returned request state = %q", approved.State)
	}

	// Hooks can be cleared; a nil OnEvent must never be called.
	svc.SetHooks(Hooks{})
	if _, err := svc.Request(context.Background(), "acme", ActionIssuerRevoke, "issuer-1", "alice", 0, nil); err != nil {
		t.Fatalf("request after clearing hooks: %v", err)
	}
}
