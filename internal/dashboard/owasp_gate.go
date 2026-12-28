package dashboard

// owasp_gate.go — the authorization decision and audit trail for browser
// scans. Split out of owasp.go (same package, no behavior change).

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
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

// owaspGate runs the authorization decision the CLI runs before it scans. The
// web path is not a bypass: an offensive (intrusive) scan needs an approval
// entry AND the ticket naming it, exactly like `Sift pentest`.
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

func owaspGate(op authz.Operation, target, ticket string) (owaspGateOutcome, error) {
	pol, err := authz.LoadPolicyOrDefault(authz.DefaultPolicyPath())
	if err != nil {
		return owaspGateOutcome{}, err
	}
	if env := os.Getenv("SIFT_ALLOW"); env != "" {
		if err := pol.AddEnvRules(env); err != nil {
			return owaspGateOutcome{}, err
		}
	}

	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tgt, err := authz.Classify(ctx, target, nil)
	if err != nil {
		return owaspGateOutcome{}, err
	}

	out := owaspGateOutcome{Allowed: true, Class: tgt.Class().String(), ClassValue: tgt.Class()}
	for _, ip := range tgt.IPs {
		out.IPs = append(out.IPs, ip.String())
	}

	if tgt.Class() == authz.ClassMetadata {
		out.Allowed = false
		out.Rule = "metadata-denied"
		out.Reason = fmt.Sprintf("refusing to send traffic to cloud instance metadata (%s) — this is the credential-theft path", tgt.Host)
		return out, nil
	}
	// Resolve ticket (request field or env).
	tok := strings.TrimSpace(ticket)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("SIFT_TICKET"))
	}
	if tgt.Class() == authz.ClassLoopback {
		out.Allowed = true
		out.Rule = "localhost-free"
		out.Reason = "localhost target is free"
		return out, nil
	}
	// External active runs require encrypted SIFT-TKT.v1 ticket.
	if tok == "" {
		out.Allowed = false
		out.Rule = "ticket-required"
		out.Reason = authz.TicketDenialMessage() + " (missing ticket)"
		return out, nil
	}
	if _, err := authz.VerifyTicketToken(tok, target, now); err != nil {
		out.Allowed = false
		out.Rule = "ticket-invalid"
		out.Reason = authz.TicketDenialMessage() + " (" + err.Error() + ")"
		return out, nil
	}

	var d authz.Decision
	switch {
	case op == authz.OpPentest:
		// Offensive operation: an approval entry must exist in the policy AND
		// the caller must name its ticket. Neither alone is enough.
		if strings.TrimSpace(ticket) == "" {
			d = authz.Decision{Class: tgt.Class(), Reason: fmt.Sprintf(
				"intrusive scanning of %s requires an authorization ticket approved with `Sift authorize add`", tgt.Host)}
		} else if pat, ok := pol.AuthorizedBy(tgt, ticket, now); ok {
			d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: pat,
				Reason: fmt.Sprintf("authorization ticket %q (%s)", ticket, pat)}
		} else {
			d = authz.Decision{Class: tgt.Class(), Reason: fmt.Sprintf(
				"no active authorization with ticket %q covers %s", ticket, tgt.Host)}
		}
	case strings.TrimSpace(ticket) != "":
		if pat, ok := pol.AuthorizedBy(tgt, ticket, now); ok {
			d = authz.Decision{Allowed: true, Class: tgt.Class(), Rule: pat,
				Reason: fmt.Sprintf("authorization ticket %q (%s)", ticket, pat)}
		} else {
			d = authz.Decision{Class: tgt.Class(), Reason: fmt.Sprintf(
				"no active authorization with ticket %q covers %s", ticket, tgt.Host)}
		}
	default:
		d = pol.Check(tgt, op, now)
	}

	out.Allowed = d.Allowed
	out.Rule = d.Rule
	out.Reason = d.Reason
	return out, nil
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

// owaspGateLoadTest applies load-test safe-point policy.
// <=50 users on loopback/safe-bounded local targets is free; >50 requires ticket.
func owaspGateLoadTest(target, ticket string, users int) (owaspGateOutcome, error) {
	pol, err := authz.LoadPolicyOrDefault(authz.DefaultPolicyPath())
	if err != nil {
		return owaspGateOutcome{}, err
	}
	if env := os.Getenv("SIFT_ALLOW"); env != "" {
		if err := pol.AddEnvRules(env); err != nil {
			return owaspGateOutcome{}, err
		}
	}
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tgt, err := authz.Classify(ctx, target, nil)
	if err != nil {
		return owaspGateOutcome{}, err
	}
	out := owaspGateOutcome{Allowed: true, Class: tgt.Class().String(), ClassValue: tgt.Class()}
	for _, ip := range tgt.IPs {
		out.IPs = append(out.IPs, ip.String())
	}
	if tgt.Class() == authz.ClassMetadata {
		out.Allowed = false
		out.Rule = "metadata-denied"
		out.Reason = fmt.Sprintf("refusing to send traffic to cloud instance metadata (%s) — this is the credential-theft path", tgt.Host)
		return out, nil
	}
	safeBounded := users > 0 && users <= 50 && (tgt.Class() == authz.ClassLoopback || tgt.Class() == authz.ClassPrivate)
	ticketRequired := users > 50 || tgt.Class() != authz.ClassLoopback
	if safeBounded {
		ticketRequired = false
	}
	tok := strings.TrimSpace(ticket)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("SIFT_TICKET"))
	}
	if !ticketRequired {
		out.Rule = "safe-load-free"
		out.Reason = fmt.Sprintf("load test allowed without ticket (users=%d)", users)
		if tgt.Class() == authz.ClassLoopback && users <= 50 {
			out.Rule = "localhost-free"
			out.Reason = "localhost target is free"
		}
		return out, nil
	}
	if tok == "" {
		out.Allowed = false
		out.Rule = "ticket-required"
		out.Reason = authz.TicketDenialMessage() + " (missing ticket)"
		return out, nil
	}
	claims, err := authz.VerifyTicketToken(tok, target, now)
	if err != nil {
		out.Allowed = false
		out.Rule = "ticket-invalid"
		out.Reason = authz.TicketDenialMessage() + " (" + err.Error() + ")"
		return out, nil
	}
	// For load test execution we verify here; actual consumption happens in shared gate/CLI paths.
	_ = claims
	_ = pol
	out.Rule = "encrypted-ticket"
	out.Reason = fmt.Sprintf("valid encrypted ticket for %s", claims.Target)
	return out, nil
}
