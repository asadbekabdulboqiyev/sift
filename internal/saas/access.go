package saas

// access.go - the SaaS admission gate: domain ownership plus quota.
//
// In SaaS mode a tenant must prove it controls a domain (the dc6cb43 token
// published as DNS TXT or /.well-known) before it can run active load above
// the free-tier rate or any intrusive scan. Passive work stays open: it is the
// lead magnet. The quota check runs for every tenant, and the gate never
// reserves a counter unless the caller asks it to.

import (
	"context"
	"fmt"
)

// ActiveLoadRPSThreshold is the rate above which active load needs a verified
// domain (the free plan's ceiling).
const ActiveLoadRPSThreshold = 50

// DomainProof is what the tenant published for one domain.
type DomainProof struct {
	// TXTRecords are the domain's DNS TXT values.
	TXTRecords []string
	// WellKnown is the body of /.well-known/sift-verify.txt, if fetched.
	WellKnown []byte
}

// AccessRequest is one job asking to run.
type AccessRequest struct {
	TenantID string        `json:"tenant_id"`
	Domain   string        `json:"domain,omitempty"`
	Kind     OperationKind `json:"kind"`
	RPS      int           `json:"rps,omitempty"`
	Count    int           `json:"count,omitempty"`
	Proof    DomainProof   `json:"-"`
}

// AccessDecision is the admission answer.
type AccessDecision struct {
	Allowed        bool          `json:"allowed"`
	Reason         string        `json:"reason,omitempty"`
	DomainRequired bool          `json:"domain_required"`
	DomainVerified bool          `json:"domain_verified"`
	Quota          QuotaDecision `json:"quota"`
}

// AccessGate combines the domain proof, the stored verification and the quota.
type AccessGate struct {
	// SaaS enables the domain requirement (--saas-mode).
	SaaS bool
	// Secret is the server-side value the dc6cb43 token is derived from.
	Secret string
	// Domains is the verified-domain store; nil skips the stored check.
	Domains DomainRepo
	// Quota is the plan enforcer (required).
	Quota *QuotaEnforcer
}

// Check evaluates a request without consuming quota.
func (g *AccessGate) Check(ctx context.Context, req AccessRequest) (AccessDecision, error) {
	if g.Quota == nil {
		return AccessDecision{}, fmt.Errorf("saas: access gate has no quota enforcer")
	}
	quota, err := g.Quota.Check(ctx, req.TenantID, QuotaRequest{Kind: req.Kind, RPS: req.RPS, Count: req.Count})
	if err != nil {
		return AccessDecision{}, err
	}
	dec := AccessDecision{Quota: quota}

	// Domain rule: intrusive always, active load above the free ceiling.
	dec.DomainRequired = g.SaaS && (req.Kind == OpIntrusive || (req.Kind == OpActive && req.RPS > ActiveLoadRPSThreshold))
	if dec.DomainRequired {
		reason := g.verifyDomain(ctx, req)
		if reason != "" {
			dec.Allowed = false
			dec.Reason = reason
			return dec, nil
		}
		dec.DomainVerified = true
	}

	if !quota.Allowed {
		dec.Allowed = false
		dec.Reason = quota.Reason
		return dec, nil
	}
	dec.Allowed = true
	return dec, nil
}

// Reserve evaluates and, when allowed, consumes one unit of quota.
func (g *AccessGate) Reserve(ctx context.Context, req AccessRequest) (AccessDecision, error) {
	dec, err := g.Check(ctx, req)
	if err != nil || !dec.Allowed {
		return dec, err
	}
	quota, err := g.Quota.Reserve(ctx, req.TenantID, QuotaRequest{Kind: req.Kind, RPS: req.RPS, Count: req.Count})
	if err != nil {
		return AccessDecision{}, err
	}
	dec.Quota = quota
	return dec, nil
}

// verifyDomain returns "" when the domain is proven, or the denial reason.
func (g *AccessGate) verifyDomain(ctx context.Context, req AccessRequest) string {
	domain := normalizeDomain(req.Domain)
	if domain == "" {
		return "a domain is required for this operation"
	}
	expected := Token(req.TenantID, domain, g.Secret)
	published := ""
	if tok, ok := ParseTXT(req.Proof.TXTRecords); ok {
		published = tok
	} else if tok, ok := ParseWellKnown(req.Proof.WellKnown); ok {
		published = tok
	}
	if !Verify(published, expected) {
		return fmt.Sprintf("domain ownership is not proven for %s: publish %q as a DNS TXT record or %q at %s",
			domain, TXTRecord(expected), expected, WellKnownPath)
	}
	if g.Domains != nil {
		stored, err := g.Domains.Get(ctx, domain)
		if err != nil {
			return fmt.Sprintf("domain %s is not registered for any tenant", domain)
		}
		if stored.TenantID != req.TenantID {
			return fmt.Sprintf("domain %s belongs to another tenant", domain)
		}
		if !stored.Verified() {
			return fmt.Sprintf("domain %s is registered but its ownership was never verified", domain)
		}
	}
	return ""
}

// ActiveLoadNeedsDomain reports whether a kind+rps pair requires a domain in
// SaaS mode (exported so the CLI can print the rule).
func ActiveLoadNeedsDomain(kind OperationKind, rps int) bool {
	return kind == OpIntrusive || (kind == OpActive && rps > ActiveLoadRPSThreshold)
}
