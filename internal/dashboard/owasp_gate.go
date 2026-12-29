package dashboard

// owasp_gate.go — the authorization decision and audit trail for browser
// scans. Split out of owasp.go (same package, no behavior change).

import (
	"net/http"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/gate"
)

// owaspGateOutcome is one authorization decision, with everything the audit
// entry needs.
type owaspGateOutcome struct {
	Allowed bool
	Class   string
	// ClassValue is the same class as Class, kept as the typed value so a
	// handler can hand it to authz.DialControl and have the decision re-applied
	// to the address the socket actually connects to. Classify resolves the
	// name once; the dialer resolves it again, and DNS may answer differently.
	ClassValue authz.Class
	Rule       string
	Reason     string
	IPs        []string
}

// owaspGate runs the authorization decision the CLI runs before it scans.
// Passive mode is always free (no ticket/domain proof). Localhost/private
// targets are always free. Public active targets require domain ownership proof.
func gateHTTPError(err error) (int, string) {
	if err == nil {
		return http.StatusBadRequest, "invalid target"
	}
	msg := err.Error()
	// Target parse/resolve errors are client errors; policy/internal errors are not.
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "resolve") || strings.Contains(lower, "cannot parse host") || strings.Contains(lower, "empty target") || strings.Contains(lower, "no addresses") || strings.Contains(lower, "invalid target") {
		return http.StatusBadRequest, "invalid or unresolvable target: " + msg
	}
	return http.StatusInternalServerError, "authorization policy error"
}

func owaspGate(op authz.Operation, target, ticket string, passive ...bool) (owaspGateOutcome, error) {
	isPassive := len(passive) > 0 && passive[0]
	_ = ticket // deprecated: no ticket gating; domain proof / passive / local rules apply
	out, err := gate.Evaluate(op, []string{target}, gate.Config{Passive: isPassive})
	if err != nil {
		return owaspGateOutcome{}, err
	}
	return owaspGateOutcome{
		Allowed:    out.Allowed,
		Class:      out.Class,
		ClassValue: out.ClassValue,
		Rule:       out.Rule,
		Reason:     out.Reason,
		IPs:        out.IPs,
	}, nil
}

// scopeAuditSuffix records operator-widened scope in the audit trail. The
// ticket gate authorizes the *target*; the Allow/AllowAll/Offsite flags
// then widen where probes may land beyond it. Without this suffix the
// trail showed a single host while the scan could touch many — the
// widening was invisible to anyone reviewing `Sift audit show`.
func scopeAuditSuffix(allow []string, allowAll, offsite bool) string {
	suffix := "; scope=target-host"
	switch {
	case allowAll:
		suffix = "; scope=allow-all"
	case len(allow) > 0:
		suffix = "; scope=" + strings.Join(allow, ",")
	}
	if offsite {
		suffix += "; offsite=true"
	}
	return suffix
}

// owaspAudit appends the decision to the dashboard's audit log — the same
// hash-chained file the CLI writes, kept next to the dashboard's own state.
func owaspAudit(e authz.Entry) error {
	// One trail for every entry point, so `Sift audit` shows scans
	// started from the browser alongside those started from a shell.
	log, err := authz.Open(authz.DefaultAuditPath())
	if err != nil {
		return err
	}
	_, appendErr := log.Append(e)
	closeErr := log.Close()
	if appendErr != nil {
		return appendErr
	}
	return closeErr
}

// dashboardRunGate applies the same load-test policy as CLI/shared gate:
// loopback/private RFC1918 targets are free (no caps), public external targets
// require self-serve domain ownership proof and are subject to public caps.
func dashboardRunGate(target string, users, rps, durationSeconds int) (owaspGateOutcome, error) {
	out, err := gate.Evaluate(authz.OpLoadTest, []string{target}, gate.Config{
		LoadUsers:       users,
		RPS:             rps,
		DurationSeconds: durationSeconds,
	})
	if err != nil {
		return owaspGateOutcome{}, err
	}
	return owaspGateOutcome{
		Allowed:    out.Allowed,
		Class:      out.Class,
		ClassValue: out.ClassValue,
		Rule:       out.Rule,
		Reason:     out.Reason,
		IPs:        out.IPs,
	}, nil
}
