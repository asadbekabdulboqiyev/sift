// Package app holds shared application services: orchestration used by
// more than one entry point (CLI, dashboard handlers, audit360), extracted
// from duplicated per-caller wiring (audit W6, 2026-12-08).
//
// The first service is RunScannerFamilies: the passive+intrusive scanner
// families every pentest-style flow runs through the same authorization
// gate. Before extraction the dashboard pentest handler and the OWASP
// handler each carried a near-identical copy of this loop (differing only
// in progress emission, context, and finding conversion), and the CLI
// deep scan re-tested findings through its own wiring. Callers now share
// scanner construction, family gating, ordering, error reporting and
// optional false-positive annotation; presentation (notes, live events,
// result shapes) stays with the caller via callbacks.
package app

import (
	"context"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// FamilyCallbacks receives family execution events in execution order.
// All fields are optional; errors are reported through the callbacks at
// the point of failure so callers can preserve their note/event ordering.
type FamilyCallbacks struct {
	// OnFinding receives each finding after optional annotation.
	OnFinding func(scanner.Vulnerability)
	// OnPassiveStart fires before the passive family runs.
	OnPassiveStart func()
	// OnPassiveError fires when the passive scanner cannot be built.
	OnPassiveError func(error)
	// OnIntrusiveFamilies fires with the enabled family names before the
	// intrusive scan starts (only when at least one family is enabled).
	OnIntrusiveFamilies func(families []string)
	// OnIntrusiveError fires when the intrusive scanner cannot be built.
	OnIntrusiveError func(error)
	// OnPassiveDone fires after the passive scan with finding/probe-note
	// counts (CLI progress reporting; dashboard ignores it).
	OnPassiveDone func(findings int, probeNotes int)
	// OnIntrusiveDone fires after the intrusive scan with the enabled
	// families and finding count (CLI progress reporting).
	OnIntrusiveDone func(families []string, findings int)
}

// FamilyOptions selects which scanner families participate.
type FamilyOptions struct {
	Passive       bool
	PassiveOpts   scanner.PassiveOptions
	Intrusive     bool
	IntrusiveOpts scanner.IntrusiveOptions
}

// RunFamilies executes the passive then intrusive scanner families
// against target through gate, annotating each finding when verifier is
// non-nil. Ordering and error points match the pre-extraction dashboard
// loops exactly; callers keep all presentation decisions.
func RunFamilies(ctx context.Context, target string, gate *scanner.Guard, verifier *scanner.Verifier, opts FamilyOptions, cb FamilyCallbacks) {
	if ctx == nil {
		ctx = context.Background()
	}
	emit := func(f scanner.Vulnerability) {
		if verifier != nil {
			f = verifier.Annotate(target, []scanner.Vulnerability{f})[0]
		}
		if cb.OnFinding != nil {
			cb.OnFinding(f)
		}
	}
	if opts.Passive {
		if cb.OnPassiveStart != nil {
			cb.OnPassiveStart()
		}
		if ps, perr := scanner.NewPassiveScanner(target, gate, opts.PassiveOpts); perr == nil {
			found := ps.ScanAll(ctx)
			for _, f := range found {
				emit(f)
			}
			if cb.OnPassiveDone != nil {
				cb.OnPassiveDone(len(found), len(ps.Notes()))
			}
		} else if cb.OnPassiveError != nil {
			cb.OnPassiveError(perr)
		}
	}
	if opts.Intrusive && ctx.Err() == nil {
		if is, ierr := scanner.NewIntrusiveScanner(target, gate, opts.IntrusiveOpts); ierr == nil {
			if families := is.Enabled(); len(families) > 0 {
				if cb.OnIntrusiveFamilies != nil {
					cb.OnIntrusiveFamilies(families)
				}
				found := is.ScanAll(ctx)
				for _, f := range found {
					emit(f)
				}
				if cb.OnIntrusiveDone != nil {
					cb.OnIntrusiveDone(families, len(found))
				}
			}
		} else if cb.OnIntrusiveError != nil {
			cb.OnIntrusiveError(ierr)
		}
	}
}
