// Package autopilot runs Sift's closed defense loop as a deterministic state
// machine:
//
//	discover -> confirm -> virtual-patch -> remediate -> attest
//
// Every action is injected as a capability, so the loop is fully testable and
// the CLI decides which real engines to plug in. A failed step is recorded and
// the loop continues (one broken patch must not stop the attestation); the
// timeline is the war-room record and the outcome states honestly what ran.
package autopilot

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// Phase is one stage of the loop.
type Phase string

// The phases in execution order.
const (
	PhaseDiscover     Phase = "discover"
	PhaseConfirm      Phase = "confirm"
	PhaseVirtualPatch Phase = "virtual-patch"
	PhaseRemediate    Phase = "remediate"
	PhaseAttest       Phase = "attest"
	PhaseDone         Phase = "done"
)

// Finding is one discovered weakness.
type Finding struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	URL       string `json:"url,omitempty"`
	Client    string `json:"client,omitempty"` // attacker address, when known
	Confirmed bool   `json:"confirmed"`
}

// Event is one timeline entry (the war-room feed).
type Event struct {
	Seq       int       `json:"seq"`
	At        time.Time `json:"at"`
	Phase     Phase     `json:"phase"`
	Status    string    `json:"status"` // OK, SKIP or FAIL
	FindingID string    `json:"finding_id,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Remediation summarises the source-code fix.
type Remediation struct {
	Files int    `json:"files"`
	Fixes int    `json:"fixes"`
	Patch string `json:"patch,omitempty"`
}

// Timeline is the whole run.
type Timeline struct {
	Target      string    `json:"target"`
	Repo        string    `json:"repo,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	Outcome     string    `json:"outcome"` // success, degraded, failed, no-findings
	Events      []Event   `json:"events"`
	Findings    int       `json:"findings"`
	Confirmed   int       `json:"confirmed"`
	Patched     int       `json:"patched"`
	Remediated  int       `json:"remediated"`
	Attestation string    `json:"attestation,omitempty"`
}

// Capabilities are the loop's actions. A nil capability is recorded as SKIP.
type Capabilities struct {
	Discover     func(ctx context.Context, target string) ([]Finding, error)
	VirtualPatch func(ctx context.Context, f Finding) error
	Remediate    func(ctx context.Context, findings []Finding) (Remediation, error)
	Attest       func(ctx context.Context, timeline *Timeline) (string, error)
}

// Options configures one run.
type Options struct {
	// MaxFindings caps the loop (default 20): a flood must not turn into an
	// unbounded number of live requests.
	MaxFindings int
	// DryRun plans without executing any action.
	DryRun bool
	// Now is the clock (tests pin it).
	Now func() time.Time
}

// Request is one invocation.
type Request struct {
	Target string
	Repo   string
}

// Autopilot is the loop.
type Autopilot struct {
	caps Capabilities
	opts Options
}

// New wires a loop.
func New(caps Capabilities, opts Options) *Autopilot {
	if opts.MaxFindings <= 0 {
		opts.MaxFindings = 20
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Autopilot{caps: caps, opts: opts}
}

// severityRank orders findings deterministically (critical first).
func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// sortFindings is the deterministic order: severity desc, then id.
func sortFindings(in []Finding) []Finding {
	out := append([]Finding(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity); ri != rj {
			return ri > rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Run executes the loop. It returns the timeline even on failure: the record
// of what happened is never lost.
func (a *Autopilot) Run(ctx context.Context, req Request) (*Timeline, error) {
	tl := &Timeline{Target: req.Target, Repo: req.Repo, StartedAt: a.opts.Now()}
	add := func(phase Phase, status, findingID, detail string) {
		tl.Events = append(tl.Events, Event{
			Seq: len(tl.Events) + 1, At: a.opts.Now(), Phase: phase,
			Status: status, FindingID: findingID, Detail: detail,
		})
	}
	failures := 0

	var confirmed []Finding

	// 1. Discovery.
	switch {
	case a.caps.Discover == nil:
		add(PhaseDiscover, "SKIP", "", "no discovery engine configured")
	case a.opts.DryRun:
		add(PhaseDiscover, "SKIP", "", "dry-run: discovery not executed")
	default:
		findings, err := a.caps.Discover(ctx, req.Target)
		if err != nil {
			add(PhaseDiscover, "FAIL", "", err.Error())
			return a.finish(tl, "failed"), err
		}
		tl.Findings = len(findings)
		add(PhaseDiscover, "OK", "", fmt.Sprintf("%d finding(s)", len(findings)))
		findings = sortFindings(findings)
		if len(findings) > a.opts.MaxFindings {
			findings = findings[:a.opts.MaxFindings]
		}

		// 2. Confirmation + 3. virtual patching.
		for _, f := range findings {
			if !f.Confirmed {
				add(PhaseConfirm, "SKIP", f.ID, "not confirmed: "+f.Title)
				continue
			}
			tl.Confirmed++
			confirmed = append(confirmed, f)
			add(PhaseConfirm, "OK", f.ID, f.Title)
			switch {
			case a.opts.DryRun:
				add(PhaseVirtualPatch, "SKIP", f.ID, "dry-run: no rule pushed")
			case a.caps.VirtualPatch == nil:
				add(PhaseVirtualPatch, "SKIP", f.ID, "no shield datapath configured")
			default:
				if err := a.caps.VirtualPatch(ctx, f); err != nil {
					failures++
					add(PhaseVirtualPatch, "FAIL", f.ID, err.Error())
					continue
				}
				tl.Patched++
				add(PhaseVirtualPatch, "OK", f.ID, "blocked at the shield/kernel datapath")
			}
		}

	}

	// 4. Source remediation (recorded even when discovery found nothing).
	switch {
	case a.opts.DryRun:
		add(PhaseRemediate, "SKIP", "", "dry-run: no source patch")
	case a.caps.Remediate == nil:
		add(PhaseRemediate, "SKIP", "", "no code-fix engine configured")
	case req.Repo == "":
		add(PhaseRemediate, "SKIP", "", "no --repo given")
	case len(confirmed) == 0:
		add(PhaseRemediate, "SKIP", "", "no confirmed finding")
	default:
		rem, err := a.caps.Remediate(ctx, confirmed)
		if err != nil {
			failures++
			add(PhaseRemediate, "FAIL", "", err.Error())
		} else {
			tl.Remediated = rem.Fixes
			add(PhaseRemediate, "OK", "", fmt.Sprintf("%d fix(es) in %d file(s) -> %s", rem.Fixes, rem.Files, rem.Patch))
		}
	}
	// 5. Attestation (always attempted: the record of the run is the point).
	switch {
	case a.opts.DryRun:
		add(PhaseAttest, "SKIP", "", "dry-run: no attestation")
	case a.caps.Attest == nil:
		add(PhaseAttest, "SKIP", "", "no attestation engine configured")
	default:
		ref, err := a.caps.Attest(ctx, tl)
		if err != nil {
			failures++
			add(PhaseAttest, "FAIL", "", err.Error())
		} else {
			tl.Attestation = ref
			add(PhaseAttest, "OK", "", "ss-cert/v7 proof: "+ref)
		}
	}

	outcome := "success"
	switch {
	case tl.Findings == 0:
		outcome = "no-findings"
	case failures > 0:
		outcome = "degraded"
	}
	return a.finish(tl, outcome), nil
}

// finish closes the timeline and records the outcome event.
func (a *Autopilot) finish(tl *Timeline, outcome string) *Timeline {
	tl.Outcome = outcome
	tl.EndedAt = a.opts.Now()
	tl.Events = append(tl.Events, Event{
		Seq: len(tl.Events) + 1, At: tl.EndedAt, Phase: PhaseDone,
		Status: "OK", Detail: "outcome: " + outcome,
	})
	return tl
}
