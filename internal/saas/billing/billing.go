package billing

// billing.go - the provider-agnostic billing engine.
//
// A Provider verifies one webhook's signature and decodes it into an Event in
// the engine's own terms. The Processor then applies it idempotently: the
// (provider, event_id) log makes a retried delivery a no-op, and the plan
// update itself is idempotent so a crash between apply and record replays the
// same update instead of losing it.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/saas"
)

// EventType is the normalized meaning of a provider event.
type EventType string

// The normalized event types.
const (
	EventPaymentSucceeded      EventType = "payment.succeeded"
	EventSubscriptionCancelled EventType = "subscription.cancelled"
	EventRefunded              EventType = "refunded"
	EventIgnored               EventType = "ignored"
)

// Event is one verified webhook.
type Event struct {
	Provider    string
	EventID     string
	Type        EventType
	TenantID    string
	Plan        saas.PlanTier
	AmountMinor int64
	Currency    string
	OccurredAt  time.Time
	Detail      string
}

// Provider verifies and decodes one webhook.
type Provider interface {
	Name() string
	Parse(headers http.Header, raw []byte) (Event, error)
}

// Sentinel errors.
var (
	ErrSignature = errors.New("billing: signature verification failed")
	ErrPayload   = errors.New("billing: malformed payload")
	ErrTenant    = errors.New("billing: event names no tenant")
	ErrPlan      = errors.New("billing: event names no valid plan")
	ErrProvider  = errors.New("billing: unknown provider")
)

// TenantPlanner is the tenant surface the processor needs.
type TenantPlanner interface {
	Get(ctx context.Context, id string) (saas.Tenant, error)
	SetPlan(ctx context.Context, id string, plan saas.PlanTier) error
}

// EventLog is the durable idempotency log.
type EventLog interface {
	Has(ctx context.Context, provider, eventID string) (bool, error)
	Record(ctx context.Context, ev saas.BillingEvent) error
}

// Outcome describes what one delivery did.
type Outcome struct {
	Provider  string        `json:"provider"`
	EventID   string        `json:"event_id"`
	TenantID  string        `json:"tenant_id,omitempty"`
	Type      EventType     `json:"type"`
	Plan      saas.PlanTier `json:"plan_tier,omitempty"`
	Duplicate bool          `json:"duplicate"`
	Applied   bool          `json:"applied"`
	Detail    string        `json:"detail,omitempty"`
}

// Processor applies verified events to the tenant store.
type Processor struct {
	Tenants TenantPlanner
	Events  EventLog
	Now     func() time.Time
}

// NewProcessor wires a processor.
func NewProcessor(tenants TenantPlanner, events EventLog) *Processor {
	return &Processor{Tenants: tenants, Events: events, Now: func() time.Time { return time.Now().UTC() }}
}

func (p *Processor) now() time.Time {
	if p.Now == nil {
		return time.Now().UTC()
	}
	return p.Now().UTC()
}

// Handle applies one event. A duplicate delivery returns Duplicate=true and
// changes nothing.
func (p *Processor) Handle(ctx context.Context, ev Event) (Outcome, error) {
	out := Outcome{Provider: ev.Provider, EventID: ev.EventID, TenantID: ev.TenantID, Type: ev.Type, Plan: ev.Plan}
	if strings.TrimSpace(ev.EventID) == "" {
		return out, fmt.Errorf("%w: empty event id", ErrPayload)
	}
	if ev.Type == EventIgnored {
		out.Detail = ev.Detail
		return out, nil
	}
	if strings.TrimSpace(ev.TenantID) == "" {
		return out, ErrTenant
	}
	if p.Tenants == nil {
		return out, fmt.Errorf("billing: no tenant store")
	}

	// Idempotency check: a retried delivery is answered, not re-applied.
	if p.Events != nil {
		has, err := p.Events.Has(ctx, ev.Provider, ev.EventID)
		if err != nil {
			return out, err
		}
		if has {
			out.Duplicate = true
			out.Detail = "event already processed"
			return out, nil
		}
	}

	if _, err := p.Tenants.Get(ctx, ev.TenantID); err != nil {
		return out, fmt.Errorf("billing: tenant %s: %w", ev.TenantID, err)
	}

	switch ev.Type {
	case EventPaymentSucceeded:
		if !ev.Plan.Valid() {
			return out, ErrPlan
		}
		if err := p.Tenants.SetPlan(ctx, ev.TenantID, ev.Plan); err != nil {
			return out, err
		}
		out.Applied = true
		out.Detail = "plan upgraded to " + ev.Plan.String()
	case EventSubscriptionCancelled, EventRefunded:
		if err := p.Tenants.SetPlan(ctx, ev.TenantID, saas.PlanFree); err != nil {
			return out, err
		}
		out.Plan = saas.PlanFree
		out.Applied = true
		out.Detail = "plan downgraded to free"
	default:
		out.Detail = "event does not change a plan"
	}

	// Record after applying: a crash here replays the same idempotent update.
	if p.Events != nil {
		rec := saas.BillingEvent{
			Provider: ev.Provider, EventID: ev.EventID, TenantID: ev.TenantID,
			Type: string(ev.Type), Plan: out.Plan, AmountMinor: ev.AmountMinor,
			Currency: ev.Currency, ReceivedAt: p.now(),
		}
		if err := p.Events.Record(ctx, rec); err != nil {
			if errors.Is(err, saas.ErrConflict) {
				out.Duplicate = true
				return out, nil
			}
			return out, err
		}
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// Shared adapter helpers
// -----------------------------------------------------------------------------

// hmacSHA256Hex is the signature form every adapter here uses.
func hmacSHA256Hex(secret string, msg []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

// verifyHMAC compares a received signature with the computed one in constant
// time. Both hex strings are case-insensitive.
func verifyHMAC(secret string, msg []byte, received string) error {
	want := hmacSHA256Hex(secret, msg)
	got := strings.ToLower(strings.TrimSpace(received))
	if got == "" || !hmac.Equal([]byte(got), []byte(want)) {
		return ErrSignature
	}
	return nil
}

// planFor resolves a plan from metadata, then a product/price id map, then the
// adapter's default. An unknown name is an error, never a silent free plan.
func planFor(name string, id string, plans map[string]saas.PlanTier, fallback saas.PlanTier) (saas.PlanTier, error) {
	if p, ok := saas.ParsePlanTier(name); ok {
		return p, nil
	}
	if id != "" {
		if p, ok := plans[id]; ok {
			return p, nil
		}
	}
	if fallback.Valid() {
		return fallback, nil
	}
	return "", ErrPlan
}

func nowOr(now func() time.Time) time.Time {
	if now == nil {
		return time.Now().UTC()
	}
	return now().UTC()
}
