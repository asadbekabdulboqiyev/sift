// Package alertwire connects security events to the alerting dispatcher:
// emergency-latch transitions (circuit), quorum request/approval events and
// drift alerts. It exists so the producers never import the notifiers and the
// notifiers stay free of process state: only this package knows both sides.
//
// Every adapter is non-blocking: alerting.Enqueue drops rather than waits, so
// wiring a notifier can never slow the kill switch or the approval path.
package alertwire

import (
	"context"
	"fmt"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/alerting"
	"github.com/asadbekabdulboqiyev/sift/internal/drift"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
)

// CircuitEvent renders one emergency-latch transition.
func CircuitEvent(stopped bool, reason string) alerting.Event {
	if stopped {
		title := "Emergency stop latched"
		if reason == "" {
			reason = "emergency stop"
		}
		return alerting.Event{
			Kind:     alerting.KindCircuit,
			Severity: alerting.SeverityCritical,
			Title:    title,
			Message:  fmt.Sprintf("Outbound traffic is halted on this replica: %s. New dials are refused until an operator resets the latch.", reason),
			At:       time.Now().UTC(),
			Fields:   map[string]string{"latch": "stopped", "reason": reason},
		}
	}
	return alerting.Event{
		Kind:     alerting.KindCircuit,
		Severity: alerting.SeverityInfo,
		Title:    "Emergency stop reset",
		Message:  "The emergency latch was cleared by an operator; outbound traffic may resume.",
		At:       time.Now().UTC(),
		Fields:   map[string]string{"latch": "clear"},
	}
}

// InstallGuardObserver routes emergency-latch transitions to alerting. It
// replaces any previously installed observer.
func InstallGuardObserver() {
	guard.SetEmergencyObserver(func(stopped bool, reason string) {
		alerting.Enqueue(CircuitEvent(stopped, reason))
	})
}

// QuorumEvent renders one quorum hook event.
func QuorumEvent(ev quorum.Event) alerting.Event {
	switch ev.Kind {
	case quorum.EventApproved:
		officer := ""
		if ev.Approval != nil {
			officer = ev.Approval.Officer
		}
		sev := alerting.SeverityInfo
		if ev.Request.State == quorum.StateApproved {
			sev = alerting.SeverityWarning
		}
		return alerting.Event{
			Kind:     alerting.KindQuorum,
			Severity: sev,
			Title:    fmt.Sprintf("Quorum approval %s (%s)", ev.Request.Action, officer),
			Message: fmt.Sprintf("Officer %q approved request %s for %s; state is now %s (%d/%d).",
				officer, ev.Request.ID, ev.Request.Resource, ev.Request.State, len(ev.Request.Approvals), ev.Request.Threshold),
			At: time.Now().UTC(),
			Fields: map[string]string{
				"request":  ev.Request.ID,
				"action":   ev.Request.Action,
				"resource": ev.Request.Resource,
				"officer":  officer,
				"state":    ev.Request.State,
				"tenant":   ev.Request.TenantID,
			},
		}
	default:
		return alerting.Event{
			Kind:     alerting.KindQuorum,
			Severity: alerting.SeverityInfo,
			Title:    fmt.Sprintf("Quorum request %s", ev.Request.Action),
			Message: fmt.Sprintf("An approval request %s was opened for %s on %s (threshold %d).",
				ev.Request.ID, ev.Request.Action, ev.Request.Resource, ev.Request.Threshold),
			At: time.Now().UTC(),
			Fields: map[string]string{
				"request":  ev.Request.ID,
				"action":   ev.Request.Action,
				"resource": ev.Request.Resource,
				"tenant":   ev.Request.TenantID,
			},
		}
	}
}

// InstallQuorumHooks routes quorum request/approval events to alerting. It
// replaces any hooks already installed on the service.
func InstallQuorumHooks(svc *quorum.Service) {
	if svc == nil {
		return
	}
	svc.SetHooks(quorum.Hooks{OnEvent: func(ev quorum.Event) {
		alerting.Enqueue(QuorumEvent(ev))
	}})
}

// DriftEvent renders one drift alert. A critical drift is a critical
// notification; everything else is a warning (drift is never merely info).
func DriftEvent(a drift.Alert) alerting.Event {
	sev := alerting.SeverityWarning
	if a.Severity == "critical" {
		sev = alerting.SeverityCritical
	}
	return alerting.Event{
		Kind:     alerting.KindDrift,
		Severity: sev,
		Title:    fmt.Sprintf("Drift detected: %s", a.Kind),
		Message:  fmt.Sprintf("Attack-surface drift (%s, %s): %s", a.Kind, a.Severity, a.Detail),
		At:       time.Now().UTC(),
		Fields:   map[string]string{"drift_kind": a.Kind, "severity": a.Severity, "detail": a.Detail},
	}
}

// driftEmitter adapts drift alerts to the alerting dispatcher.
type driftEmitter struct{}

// Emit implements drift.Emitter.
func (driftEmitter) Emit(_ context.Context, alerts []drift.Alert) error {
	for _, a := range alerts {
		alerting.Enqueue(DriftEvent(a))
	}
	return nil
}

// DriftEmitter returns an Emitter that turns drift alerts into dispatched
// notifications. Deployments compose it with their other emitters:
//
//	eng.Emit = drift.MultiEmitter{drift.EmitterFunc(reportEmit), alertwire.DriftEmitter()}
func DriftEmitter() drift.Emitter { return driftEmitter{} }
