package scancmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

// scan_gate.go - the authorization gate for OpScan: policy loading,
// decision, audit record and the dry-run skip reason.

// ── authorization gate (OpScan) ─────────────────────────────────────────────

// scanGateOptions is the CLI surface of the authorization layer for this
// binary. There is deliberately no --allow-private: private and metadata
// targets are denied by the default policy.
type scanGateOptions struct {
	policyPath string
	auditPath  string
	authorized string
	ticket     string
	passive    bool
}

// enforceScanAuthz classifies the target, applies the policy, records an audit
// record when --audit-log is set, and returns the decision to the caller. A
// denial is an outcome (allowed=false), not an error. It returns the class the
// policy approved, so the dialer can re-apply the decision to the address
// actually connected to.
//
// Exiting is deliberately left to main: any os.Exit inside this function would
// skip the deferred cancel() below and leak the classification context.
func enforceScanAuthz(targetURL string, opts scanGateOptions) (authz.Class, bool, error) {
	policyPath := strings.TrimSpace(opts.policyPath)
	if policyPath == "" {
		policyPath = defaultPolicyPath()
	}
	pol, err := authz.LoadPolicyOrDefault(policyPath)
	if err != nil {
		return authz.ClassPublic, false, err
	}
	if env := os.Getenv("SIFT_ALLOW"); env != "" {
		if err := pol.AddEnvRules(env); err != nil {
			return authz.ClassPublic, false, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tgt, err := authz.Classify(ctx, targetURL, nil)
	if err != nil {
		return authz.ClassPublic, false, err
	}

	now := time.Now()
	var d authz.Decision
	ticket := strings.TrimSpace(opts.ticket)
	if ticket == "" {
		ticket = strings.TrimSpace(os.Getenv("SIFT_TICKET"))
	}
	switch {
	case tgt.Class() == authz.ClassMetadata:
		d = authz.Decision{Class: tgt.Class(), Reason: "refusing to send traffic to cloud instance metadata — credential-theft path"}
	case tgt.Class() == authz.ClassLoopback:
		d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "localhost-free", Reason: "localhost target is free"}
	case opts.passive:
		d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "passive-free", Reason: "passive scan is free"}
	case ticket == "":
		d = authz.Decision{Class: tgt.Class(), Reason: authz.TicketDenialMessage() + " (missing ticket)"}
	default:
		claims, remaining, err := authz.ConsumeTicket(ticket, targetURL, now)
		if err != nil {
			d = authz.Decision{Class: tgt.Class(), Reason: authz.TicketDenialMessage() + " (" + err.Error() + ")"}
		} else {
			fmt.Fprintf(os.Stderr, "  ticket accepted (%d/%d uses left)\n", remaining, claims.MaxUses)
			d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "encrypted-ticket", Reason: "valid encrypted ticket for " + claims.Target}
		}
	}

	ips := make([]string, 0, len(tgt.IPs))
	for _, ip := range tgt.IPs {
		ips = append(ips, ip.String())
	}

	if strings.TrimSpace(opts.auditPath) != "" {
		recordScanAuthz(authz.Entry{
			Action:  authz.OpScan.String(),
			Targets: []string{targetURL},
			IPs:     ips,
			Class:   tgt.Class().String(),
			Allowed: d.Allowed,
			Rule:    d.Rule,
			Reason:  d.Reason,
			Version: buildVersion,
			Argv:    os.Args,
		}, opts.auditPath)
	}

	if d.Allowed {
		if d.Rule != "" {
			fmt.Fprintf(os.Stderr, "authorization: ok (class=%s, rule=%s)\n", tgt.Class().String(), d.Rule)
		} else {
			fmt.Fprintf(os.Stderr, "authorization: ok (class=%s)\n", tgt.Class().String())
		}
		return tgt.Class(), true, nil
	}

	fmt.Fprintf(os.Stderr, "\nBLOCKED by authorization policy\n")
	fmt.Fprintf(os.Stderr, "  target: %s\n", targetURL)
	fmt.Fprintf(os.Stderr, "  reason: %s\n", d.Reason)
	return authz.ClassPublic, false, nil
}

// recordScanAuthz appends one decision to the audit log, warning (never
// failing) when the log cannot be written.
func recordScanAuthz(e authz.Entry, auditPath string) {
	log, err := authz.Open(auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: cannot write audit log: %v\n", err)
		return
	}
	_, appendErr := log.Append(e)
	_ = log.Close()
	if appendErr != nil {
		fmt.Fprintf(os.Stderr, "warning: cannot write audit log: %v\n", appendErr)
	}
}

// defaultPolicyPath is the policy location, honouring SIFT_POLICY.
func defaultPolicyPath() string {
	return authz.DefaultPolicyPath()
}
