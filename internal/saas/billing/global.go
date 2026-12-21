package billing

// global.go - the international card adapters: Stripe and Lemon Squeezy.
//
// Stripe signs "timestamp.body" with HMAC-SHA256 and lists one or more v1
// signatures in Stripe-Signature; the timestamp is checked against a tolerance
// so a captured webhook cannot be replayed forever. Lemon Squeezy signs the raw
// body and sends the hex digest in X-Signature. Both are verified in constant
// time before a single byte of the payload is trusted.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/saas"
)

// DefaultTolerance bounds how old a signed Stripe webhook may be.
const DefaultTolerance = 5 * time.Minute

// VerifyStripeSignature checks the Stripe-Signature header against the raw
// body. It is exported because it is the security-critical primitive and is
// tested on its own.
func VerifyStripeSignature(secret, header string, raw []byte, now time.Time, tolerance time.Duration) error {
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(header) == "" {
		return ErrSignature
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	var timestamp string
	var signatures []string
	for _, part := range strings.Split(header, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			timestamp = value
		case "v1":
			signatures = append(signatures, value)
		}
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: missing timestamp", ErrSignature)
	}
	age := now.Sub(time.Unix(ts, 0))
	if age > tolerance || age < -tolerance {
		return fmt.Errorf("%w: timestamp is outside the %s tolerance", ErrSignature, tolerance)
	}
	msg := []byte(timestamp + "." + string(raw))
	want := hmacSHA256Hex(secret, msg)
	for _, sig := range signatures {
		if hmacEqualFold(sig, want) {
			return nil
		}
	}
	return ErrSignature
}

// hmacEqualFold compares two hex digests without an early exit.
func hmacEqualFold(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if len(a) != len(b) || a == "" {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// StripeProvider is the Stripe webhook adapter.
type StripeProvider struct {
	Secret      string
	Tolerance   time.Duration
	Plans       map[string]saas.PlanTier // price id -> tier
	DefaultPlan saas.PlanTier
	Now         func() time.Time
}

// Name implements Provider.
func (p StripeProvider) Name() string { return "stripe" }

// Parse verifies the signature and decodes the event.
func (p StripeProvider) Parse(headers http.Header, raw []byte) (Event, error) {
	if err := VerifyStripeSignature(p.Secret, headers.Get("Stripe-Signature"), raw, nowOr(p.Now), p.Tolerance); err != nil {
		return Event{}, err
	}
	var payload struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Created int64  `json:"created"`
		Data    struct {
			Object struct {
				Metadata    map[string]string `json:"metadata"`
				AmountTotal int64             `json:"amount_total"`
				Amount      int64             `json:"amount"`
				Currency    string            `json:"currency"`
				Price       struct {
					ID string `json:"id"`
				} `json:"price"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if payload.ID == "" {
		return Event{}, fmt.Errorf("%w: no event id", ErrPayload)
	}
	ev := Event{
		Provider: "stripe",
		EventID:  payload.ID,
		TenantID: strings.TrimSpace(payload.Data.Object.Metadata["tenant_id"]),
		Currency: strings.ToUpper(payload.Data.Object.Currency),
	}
	ev.AmountMinor = payload.Data.Object.AmountTotal
	if ev.AmountMinor == 0 {
		ev.AmountMinor = payload.Data.Object.Amount
	}
	if payload.Created > 0 {
		ev.OccurredAt = time.Unix(payload.Created, 0).UTC()
	}
	switch payload.Type {
	case "checkout.session.completed", "invoice.paid", "invoice.payment_succeeded", "customer.subscription.updated":
		ev.Type = EventPaymentSucceeded
	case "customer.subscription.deleted":
		ev.Type = EventSubscriptionCancelled
	case "charge.refunded":
		ev.Type = EventRefunded
	default:
		ev.Type = EventIgnored
		ev.Detail = payload.Type
		return ev, nil
	}
	plan, err := planFor(payload.Data.Object.Metadata["plan"], payload.Data.Object.Price.ID, p.Plans, p.DefaultPlan)
	if err != nil {
		ev.Detail = err.Error()
		return ev, nil
	}
	ev.Plan = plan
	return ev, nil
}

// LemonSqueezyProvider is the Lemon Squeezy webhook adapter.
type LemonSqueezyProvider struct {
	Secret      string
	Plans       map[string]saas.PlanTier // variant id -> tier
	DefaultPlan saas.PlanTier
	Now         func() time.Time
}

// Name implements Provider.
func (p LemonSqueezyProvider) Name() string { return "lemonsqueezy" }

// Parse verifies X-Signature and decodes the event.
func (p LemonSqueezyProvider) Parse(headers http.Header, raw []byte) (Event, error) {
	if err := verifyHMAC(p.Secret, raw, headers.Get("X-Signature")); err != nil {
		return Event{}, err
	}
	var payload struct {
		Meta struct {
			EventName  string            `json:"event_name"`
			CustomData map[string]string `json:"custom_data"`
		} `json:"meta"`
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Status    string `json:"status"`
				Total     int64  `json:"total"`
				Currency  string `json:"currency"`
				VariantID int64  `json:"variant_id"`
				CreatedAt string `json:"created_at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if payload.Data.ID == "" {
		return Event{}, fmt.Errorf("%w: no subscription id", ErrPayload)
	}
	ev := Event{
		Provider:    "lemonsqueezy",
		EventID:     "lemonsqueezy:" + payload.Data.ID + ":" + payload.Meta.EventName,
		TenantID:    strings.TrimSpace(payload.Meta.CustomData["tenant_id"]),
		AmountMinor: payload.Data.Attributes.Total,
		Currency:    strings.ToUpper(payload.Data.Attributes.Currency),
	}
	if ts, err := time.Parse(time.RFC3339, payload.Data.Attributes.CreatedAt); err == nil {
		ev.OccurredAt = ts.UTC()
	}
	switch payload.Meta.EventName {
	case "subscription_created", "subscription_updated", "subscription_payment_success", "order_created":
		ev.Type = EventPaymentSucceeded
	case "subscription_cancelled", "subscription_expired":
		ev.Type = EventSubscriptionCancelled
	case "subscription_refunded", "order_refunded":
		ev.Type = EventRefunded
	default:
		ev.Type = EventIgnored
		ev.Detail = payload.Meta.EventName
		return ev, nil
	}
	variant := strconv.FormatInt(payload.Data.Attributes.VariantID, 10)
	plan, err := planFor(payload.Meta.CustomData["plan"], variant, p.Plans, p.DefaultPlan)
	if err != nil {
		ev.Detail = err.Error()
		return ev, nil
	}
	ev.Plan = plan
	return ev, nil
}
