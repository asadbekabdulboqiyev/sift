package saas

// quota.go - the plan limits and the deterministic enforcer.
//
// The table is the whole policy: a plan's monthly allowances and its request
// rate ceiling. The enforcer only compares counters with it - no heuristics,
// no rollover surprises: the period key is the UTC month, and a counter row is
// created on first use.

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Unlimited marks an unbounded allowance.
const Unlimited = -1

// PlanLimits is one plan's allowance. A negative count is unlimited.
type PlanLimits struct {
	Tier                 PlanTier `json:"tier"`
	PassiveScansPerMonth int      `json:"passive_scans_per_month"`
	ActiveAuditsPerMonth int      `json:"active_audits_per_month"`
	MaxRPS               int      `json:"max_rps"`
}

// planLimits is the frozen policy table.
//
//	free        3 passive scans/month,  no active audits,      50 RPS
//	pro         unlimited passive,     20 active audits/month, 25,000 RPS
//	scale       unlimited,             unlimited,             150,000 RPS
//	enterprise  unlimited,             unlimited,             500,000 RPS
//
// The prompt's "150k+ RPS" for scale/enterprise is split: scale sits on the
// floor, enterprise has headroom above it.
var planLimits = map[PlanTier]PlanLimits{
	PlanFree:       {PlanFree, 3, 0, 50},
	PlanPro:        {PlanPro, Unlimited, 20, 25_000},
	PlanScale:      {PlanScale, Unlimited, Unlimited, 150_000},
	PlanEnterprise: {PlanEnterprise, Unlimited, Unlimited, 500_000},
}

// LimitsFor returns a plan's limits; an unknown tier gets the free limits,
// never unlimited ones.
func LimitsFor(tier PlanTier) PlanLimits {
	if l, ok := planLimits[tier]; ok {
		return l
	}
	return planLimits[PlanFree]
}

// QuotaRequest is one job asking for admission.
type QuotaRequest struct {
	Kind OperationKind `json:"kind"`
	// RPS is the requested request rate (0 when the job does not load-test).
	RPS int `json:"rps,omitempty"`
	// Count is how many jobs to consume (default 1).
	Count int `json:"count,omitempty"`
}

// QuotaDecision is the admission answer with the numbers behind it.
type QuotaDecision struct {
	Allowed bool         `json:"allowed"`
	Reason  string       `json:"reason,omitempty"`
	Limits  PlanLimits   `json:"limits"`
	Usage   UsageCounter `json:"usage"`
}

// QuotaEnforcer checks and consumes the monthly counters.
type QuotaEnforcer struct {
	Tenants TenantRepo
	Usage   UsageRepo
	// Now is the clock; tests pin it.
	Now func() time.Time
}

// NewQuotaEnforcer builds an enforcer over a store.
func NewQuotaEnforcer(store Store) *QuotaEnforcer {
	return &QuotaEnforcer{Tenants: store.Tenants(), Usage: store.Usage(), Now: func() time.Time { return time.Now().UTC() }}
}

func (e *QuotaEnforcer) clock() time.Time {
	if e.Now == nil {
		return time.Now().UTC()
	}
	return e.Now().UTC()
}

// Check decides without consuming. It is a pure read of the tenant and its
// counters.
func (e *QuotaEnforcer) Check(ctx context.Context, tenantID string, req QuotaRequest) (QuotaDecision, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return QuotaDecision{}, err
	}
	if _, ok := ParseOperationKind(string(req.Kind)); !ok {
		return QuotaDecision{}, &FieldError{Field: "kind", Err: ErrInvalid}
	}
	tenant, err := e.Tenants.Get(ctx, tenantID)
	if err != nil {
		return QuotaDecision{}, err
	}
	usage, err := e.Usage.Get(ctx, tenantID, Period(e.clock()))
	if err != nil {
		return QuotaDecision{}, err
	}
	limits := LimitsFor(tenant.Plan)
	count := req.Count
	if count <= 0 {
		count = 1
	}
	dec := QuotaDecision{Allowed: true, Limits: limits, Usage: usage}
	deny := func(format string, args ...any) {
		dec.Allowed = false
		if dec.Reason == "" {
			dec.Reason = fmt.Sprintf(format, args...)
		}
	}
	if req.RPS > limits.MaxRPS {
		deny("requested %d RPS exceeds the %s plan limit of %d RPS", req.RPS, limits.Tier, limits.MaxRPS)
	}
	switch req.Kind {
	case OpPassive:
		if limits.PassiveScansPerMonth != Unlimited && usage.PassiveScans+count > limits.PassiveScansPerMonth {
			deny("%s plan allows %d passive scan(s) per month, %d used", limits.Tier, limits.PassiveScansPerMonth, usage.PassiveScans)
		}
	case OpActive, OpIntrusive:
		if limits.ActiveAuditsPerMonth != Unlimited && usage.ActiveAudits+count > limits.ActiveAuditsPerMonth {
			deny("%s plan allows %d active audit(s) per month, %d used", limits.Tier, limits.ActiveAuditsPerMonth, usage.ActiveAudits)
		}
	}
	return dec, nil
}

// Reserve checks and, when allowed, consumes the counter atomically from the
// caller's point of view: the decision it returns carries the updated usage.
func (e *QuotaEnforcer) Reserve(ctx context.Context, tenantID string, req QuotaRequest) (QuotaDecision, error) {
	dec, err := e.Check(ctx, tenantID, req)
	if err != nil || !dec.Allowed {
		return dec, err
	}
	count := req.Count
	if count <= 0 {
		count = 1
	}
	field := UsageActiveAudits
	if req.Kind == OpPassive {
		field = UsagePassiveScans
	}
	usage, err := e.Usage.Increment(ctx, tenantID, Period(e.clock()), field, int64(count))
	if err != nil {
		return QuotaDecision{}, err
	}
	dec.Usage = usage
	return dec, nil
}

// LimitSummary is the one-line human form of a plan's limits.
func LimitSummary(l PlanLimits) string {
	passive := fmt.Sprintf("%d passive scan(s)/mo", l.PassiveScansPerMonth)
	if l.PassiveScansPerMonth == Unlimited {
		passive = "unlimited passive scans"
	}
	active := fmt.Sprintf("%d active audit(s)/mo", l.ActiveAuditsPerMonth)
	if l.ActiveAuditsPerMonth == Unlimited {
		active = "unlimited active audits"
	}
	return strings.Join([]string{string(l.Tier), passive, active, fmt.Sprintf("%d RPS", l.MaxRPS)}, " · ")
}
