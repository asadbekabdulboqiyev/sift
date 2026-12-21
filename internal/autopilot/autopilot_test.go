package autopilot

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var fixed = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

func pinned() Options { return Options{Now: func() time.Time { return fixed }} }

func statuses(tl *Timeline) string {
	var parts []string
	for _, e := range tl.Events {
		parts = append(parts, string(e.Phase)+"="+e.Status)
	}
	return strings.Join(parts, " ")
}

func TestHappyPath(t *testing.T) {
	var patched []string
	var remFindings []Finding
	var attested *Timeline
	a := New(Capabilities{
		Discover: func(context.Context, string) ([]Finding, error) {
			return []Finding{{ID: "F-2", Title: "low thing", Severity: "low", Confirmed: true}, {ID: "F-1", Title: "SQLi", Severity: "high", Confirmed: true}}, nil
		},
		VirtualPatch: func(_ context.Context, f Finding) error { patched = append(patched, f.ID); return nil },
		Remediate: func(_ context.Context, fs []Finding) (Remediation, error) {
			remFindings = fs
			return Remediation{Files: 2, Fixes: 3, Patch: "remediation.patch"}, nil
		},
		Attest: func(_ context.Context, tl *Timeline) (string, error) {
			attested = tl
			return "autopilot-attestation.json", nil
		},
	}, pinned())

	tl, err := a.Run(context.Background(), Request{Target: "https://bank.example", Repo: "/repo"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if tl.Outcome != "success" || tl.Findings != 2 || tl.Confirmed != 2 || tl.Patched != 2 || tl.Remediated != 3 {
		t.Fatalf("timeline = %+v", tl)
	}
	if tl.Attestation != "autopilot-attestation.json" {
		t.Fatalf("attestation = %q", tl.Attestation)
	}
	// Deterministic order: high before low.
	if len(patched) != 2 || patched[0] != "F-1" || patched[1] != "F-2" {
		t.Fatalf("patched order = %v", patched)
	}
	if len(remFindings) != 2 {
		t.Fatalf("remediation findings = %v", remFindings)
	}
	if attested == nil || len(attested.Events) == 0 {
		// The attester sees the timeline as it stands: every action so far.
		t.Fatalf("attested timeline = %+v", attested)
	}
	// Sequence numbers are contiguous.
	for i, e := range tl.Events {
		if e.Seq != i+1 {
			t.Fatalf("event %d has seq %d", i, e.Seq)
		}
	}
}

func TestVirtualPatchFailureDegradesButContinues(t *testing.T) {
	attested := false
	a := New(Capabilities{
		Discover: func(context.Context, string) ([]Finding, error) {
			return []Finding{{ID: "F-1", Confirmed: true}, {ID: "F-2", Confirmed: true}}, nil
		},
		VirtualPatch: func(_ context.Context, f Finding) error {
			if f.ID == "F-1" {
				return errors.New("shield unreachable")
			}
			return nil
		},
		Attest: func(context.Context, *Timeline) (string, error) { attested = true; return "ref", nil },
	}, pinned())
	tl, err := a.Run(context.Background(), Request{Target: "https://bank.example"})
	if err != nil {
		t.Fatalf("a patch failure must not abort: %v", err)
	}
	if tl.Outcome != "degraded" || tl.Patched != 1 || !attested {
		t.Fatalf("timeline = %+v", tl)
	}
	if !strings.Contains(statuses(tl), "virtual-patch=FAIL") {
		t.Fatalf("events = %s", statuses(tl))
	}
}

func TestDiscoveryFailureIsTerminal(t *testing.T) {
	a := New(Capabilities{
		Discover: func(context.Context, string) ([]Finding, error) { return nil, errors.New("target down") },
	}, pinned())
	tl, err := a.Run(context.Background(), Request{Target: "https://bank.example"})
	if err == nil || !strings.Contains(err.Error(), "target down") {
		t.Fatalf("err = %v", err)
	}
	if tl.Outcome != "failed" || !strings.Contains(statuses(tl), "discover=FAIL") {
		t.Fatalf("timeline = %+v", tl)
	}
}

func TestNoCapabilities(t *testing.T) {
	tl, err := New(Capabilities{}, pinned()).Run(context.Background(), Request{Target: "https://x"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if tl.Outcome != "no-findings" {
		t.Fatalf("outcome = %s", tl.Outcome)
	}
	for _, phase := range []string{"discover=SKIP", "remediate=SKIP", "attest=SKIP"} {
		if !strings.Contains(statuses(tl), phase) {
			t.Errorf("events are missing %s: %s", phase, statuses(tl))
		}
	}
}

func TestDryRunExecutesNothing(t *testing.T) {
	executed := 0
	a := New(Capabilities{
		Discover:     func(context.Context, string) ([]Finding, error) { executed++; return nil, nil },
		VirtualPatch: func(context.Context, Finding) error { executed++; return nil },
		Remediate:    func(context.Context, []Finding) (Remediation, error) { executed++; return Remediation{}, nil },
		Attest:       func(context.Context, *Timeline) (string, error) { executed++; return "", nil },
	}, Options{DryRun: true, Now: func() time.Time { return fixed }})
	tl, err := a.Run(context.Background(), Request{Target: "https://x", Repo: "/r"})
	if err != nil {
		t.Fatal(err)
	}
	if executed != 0 || tl.Patched != 0 || tl.Attestation != "" {
		t.Fatalf("dry-run executed %d action(s): %+v", executed, tl)
	}
	if tl.Outcome != "no-findings" {
		t.Fatalf("outcome = %s", tl.Outcome)
	}
}

func TestMaxFindingsCapAndUnconfirmed(t *testing.T) {
	var seen []string
	a := New(Capabilities{
		Discover: func(context.Context, string) ([]Finding, error) {
			return []Finding{
				{ID: "A", Confirmed: true}, {ID: "B", Confirmed: true},
				{ID: "C", Confirmed: false}, {ID: "D", Confirmed: true},
			}, nil
		},
		VirtualPatch: func(_ context.Context, f Finding) error { seen = append(seen, f.ID); return nil },
	}, Options{MaxFindings: 3, Now: func() time.Time { return fixed }})
	tl, err := a.Run(context.Background(), Request{Target: "https://x"})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || tl.Findings != 4 || tl.Confirmed != 2 {
		t.Fatalf("seen=%v timeline=%+v", seen, tl)
	}
	if !strings.Contains(statuses(tl), "confirm=SKIP") {
		t.Fatalf("the unconfirmed finding was not skipped: %s", statuses(tl))
	}
}

func TestDeterministic(t *testing.T) {
	build := func() *Autopilot {
		return New(Capabilities{
			Discover: func(context.Context, string) ([]Finding, error) {
				return []Finding{{ID: "B", Severity: "medium", Confirmed: true}, {ID: "A", Severity: "high", Confirmed: true}}, nil
			},
			VirtualPatch: func(context.Context, Finding) error { return nil },
			Attest:       func(context.Context, *Timeline) (string, error) { return "ref", nil },
		}, pinned())
	}
	a, _ := build().Run(context.Background(), Request{Target: "https://x"})
	b, _ := build().Run(context.Background(), Request{Target: "https://x"})
	if len(a.Events) != len(b.Events) {
		t.Fatalf("%d vs %d events", len(a.Events), len(b.Events))
	}
	for i := range a.Events {
		if a.Events[i].Phase != b.Events[i].Phase || a.Events[i].Status != b.Events[i].Status || a.Events[i].FindingID != b.Events[i].FindingID {
			t.Fatalf("event %d differs: %+v vs %+v", i, a.Events[i], b.Events[i])
		}
	}
}
