package scancmd

import (
	"bufio"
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
// binary.
type scanGateOptions struct {
	policyPath string
	auditPath  string
	authorized string
	passive    bool
}

// enforceScanAuthz classifies the target, applies the policy, records an audit
// record when --audit-log is set, and returns the decision to the caller.
// Metadata targets are denied. External targets are allowed but require
// operator confirmation (handled by caller).
func enforceScanAuthz(targetURL string, opts scanGateOptions) (authz.Class, bool, string, error) {
	policyPath := strings.TrimSpace(opts.policyPath)
	if policyPath == "" {
		policyPath = defaultPolicyPath()
	}
	pol, err := authz.LoadPolicyOrDefault(policyPath)
	if err != nil {
		return authz.ClassPublic, false, "", err
	}
	if env := os.Getenv("SIFT_ALLOW"); env != "" {
		if err := pol.AddEnvRules(env); err != nil {
			return authz.ClassPublic, false, "", err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tgt, err := authz.Classify(ctx, targetURL, nil)
	if err != nil {
		return authz.ClassPublic, false, "", err
	}

	var d authz.Decision
	switch {
	case tgt.Class() == authz.ClassMetadata:
		d = authz.Decision{Class: tgt.Class(), Reason: "refusing to send traffic to cloud instance metadata — credential-theft path"}
	case tgt.Class() == authz.ClassCGNAT || tgt.Class() == authz.ClassLinkLocal || tgt.Class() == authz.ClassMulticast || tgt.Class() == authz.ClassReserved:
		d = authz.Decision{Class: tgt.Class(), Reason: fmt.Sprintf("refusing to send traffic to %s target (%s)", tgt.Class(), tgt.Host)}
	case tgt.Class() == authz.ClassLoopback || tgt.Class() == authz.ClassPrivate:
		d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "local-free", Reason: "localhost/private target is free"}
	case opts.passive:
		d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "passive-free", Reason: "passive scan is free"}
	default:
		d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: "operator-confirmation", Reason: "external target allowed; operator must confirm authorization"}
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
		return tgt.Class(), true, d.Rule, nil
	}

	fmt.Fprintf(os.Stderr, "\nBLOCKED by authorization policy\n")
	fmt.Fprintf(os.Stderr, "  target: %s\n", targetURL)
	fmt.Fprintf(os.Stderr, "  reason: %s\n", d.Reason)
	return authz.ClassPublic, false, d.Rule, nil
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


func confirmOperatorAuthorization(target string) bool {
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Authorization confirmation required")
	fmt.Fprintf(os.Stderr, "  Target: %s\n", target)
	fmt.Fprintln(os.Stderr, "  You confirm you have explicit authorization to test this target.")
	fmt.Fprintln(os.Stderr, "  Unauthorized testing may be illegal.")
	fmt.Fprint(os.Stderr, "Continue? [y/N]: ")
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(strings.ToLower(line))
	return line == "y" || line == "yes"
}
