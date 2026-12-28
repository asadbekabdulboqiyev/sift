package saas

// models.go - the SaaS control-plane value types.
//
// One migration (003_saas_tenancy) owns the schema, one Go type per table, and
// the plan tiers are a closed set: an unknown tier is an error, never a
// silently unlimited plan.

import (
	"fmt"
	"strings"
	"time"
)

// PlanTier is a subscription level.
type PlanTier string

// The plan tiers, cheapest first.
const (
	PlanFree       PlanTier = "free"
	PlanPro        PlanTier = "pro"
	PlanScale      PlanTier = "scale"
	PlanEnterprise PlanTier = "enterprise"
)

// planRanks orders the tiers so a comparison is a lookup, not a switch.
var planRanks = map[PlanTier]int{PlanFree: 0, PlanPro: 1, PlanScale: 2, PlanEnterprise: 3}

// ParsePlanTier validates a tier name.
func ParsePlanTier(s string) (PlanTier, bool) {
	p := PlanTier(strings.ToLower(strings.TrimSpace(s)))
	_, ok := planRanks[p]
	return p, ok
}

// Valid reports whether the tier is one of the four.
func (p PlanTier) Valid() bool { _, ok := planRanks[p]; return ok }

// Rank orders tiers; an unknown tier ranks below free.
func (p PlanTier) Rank() int { return planRanks[p] }

// String implements fmt.Stringer.
func (p PlanTier) String() string { return string(p) }

// OperationKind is what a job does; it decides the domain and quota rules.
type OperationKind string

// The operation kinds.
const (
	// OpPassive reads public data (headers, TLS): the free lead magnet.
	OpPassive OperationKind = "passive"
	// OpActive sends load or non-intrusive probes.
	OpActive OperationKind = "active"
	// OpIntrusive sends attack payloads (pentest, logic mutators).
	OpIntrusive OperationKind = "intrusive"
)

// ParseOperationKind validates a kind name.
func ParseOperationKind(s string) (OperationKind, bool) {
	switch k := OperationKind(strings.ToLower(strings.TrimSpace(s))); k {
	case OpPassive, OpActive, OpIntrusive:
		return k, true
	}
	return "", false
}

// Tenant is an organization.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Plan      PlanTier  `json:"plan_tier"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// APIKey is a stored key. The plaintext is never persisted: Hash is
// SHA-256(hex) of it and Prefix is the non-secret label.
type APIKey struct {
	ID         string     `json:"id"`
	TenantID   string     `json:"tenant_id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Hash       string     `json:"-"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Usable reports whether the key may authenticate at now.
func (k APIKey) Usable(now time.Time) error {
	if k.RevokedAt != nil {
		return fmt.Errorf("%w: the key is revoked", ErrUnauthorized)
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return fmt.Errorf("%w: the key expired at %s", ErrUnauthorized, k.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// VerifiedDomain is a domain ownership proof for one tenant.
type VerifiedDomain struct {
	TenantID   string     `json:"tenant_id"`
	Domain     string     `json:"domain"`
	Token      string     `json:"token"`
	Method     string     `json:"method"` // dns-txt or well-known
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Verified reports whether the proof was confirmed.
func (d VerifiedDomain) Verified() bool { return d.VerifiedAt != nil }

// ScanJob is one queued or finished unit of work.
type ScanJob struct {
	ID        string        `json:"id"`
	TenantID  string        `json:"tenant_id"`
	Kind      OperationKind `json:"kind"`
	Target    string        `json:"target"`
	Domain    string        `json:"domain,omitempty"`
	RPS       int           `json:"rps"`
	State     string        `json:"state"`
	Findings  int           `json:"findings"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
}

// Subscription is the commercial state of one tenant.
type Subscription struct {
	TenantID         string     `json:"tenant_id"`
	Plan             PlanTier   `json:"plan_tier"`
	Status           string     `json:"status"`
	Provider         string     `json:"provider"`
	ExternalID       string     `json:"external_id,omitempty"`
	Seats            int        `json:"seats"`
	CurrentPeriodEnd *time.Time `json:"current_period_end,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// UsageCounter is one tenant's monthly consumption.
type UsageCounter struct {
	TenantID     string    `json:"tenant_id"`
	Period       string    `json:"period"` // YYYY-MM
	PassiveScans int       `json:"passive_scans"`
	ActiveAudits int       `json:"active_audits"`
	Requests     int64     `json:"requests"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// UsageField names one counter column.
type UsageField string

// The counter columns that can be incremented.
const (
	UsagePassiveScans UsageField = "passive_scans"
	UsageActiveAudits UsageField = "active_audits"
	UsageRequests     UsageField = "requests"
)

// Period formats a time as the usage period key.
func Period(t time.Time) string { return t.UTC().Format("2006-01") }
