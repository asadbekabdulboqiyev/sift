package saas

// billing_events.go - the idempotency log for billing webhooks.
//
// A payment provider retries a webhook until it gets a 2xx, so the same event
// arrives more than once. Every confirmed event is recorded by
// (provider, event_id); a second delivery finds the row and is a no-op.
// Recording happens *after* the (idempotent) plan update: a crash in between
// replays the same update instead of losing it.

import (
	"context"
	"time"
)

// BillingEvent is one provider webhook.
type BillingEvent struct {
	Provider    string    `json:"provider"`
	EventID     string    `json:"event_id"`
	TenantID    string    `json:"tenant_id"`
	Type        string    `json:"type"`
	Plan        PlanTier  `json:"plan_tier,omitempty"`
	AmountMinor int64     `json:"amount_minor"`
	Currency    string    `json:"currency"`
	ReceivedAt  time.Time `json:"received_at"`
}

// BillingEventRepo is the durable idempotency log.
type BillingEventRepo interface {
	// Has reports whether the event was already processed.
	Has(ctx context.Context, provider, eventID string) (bool, error)
	// Record stores the event; a duplicate returns ErrConflict.
	Record(ctx context.Context, ev BillingEvent) error
	// ListByTenant returns a tenant's events, oldest first.
	ListByTenant(ctx context.Context, tenantID string) ([]BillingEvent, error)
}
