package billing

// uz.go - the Uzbekistan adapters: Payme (JSON-RPC) and Paylov (callback).
//
// Payme authenticates the merchant with HTTP Basic ("Paycom:<secret>") and
// speaks JSON-RPC (PerformTransaction, CancelTransaction, CheckPerformTransaction).
// Paylov signs the raw callback body with HMAC-SHA256 in X-Paylov-Signature.
// Both are verified before the payload is decoded, exactly like the global
// adapters.

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/saas"
)

// PaymeProvider is the Payme JSON-RPC adapter.
type PaymeProvider struct {
	// Key is the merchant secret shared with Payme.
	Key         string
	Plans       map[string]saas.PlanTier
	DefaultPlan saas.PlanTier
	Now         func() time.Time
}

// Name implements Provider.
func (p PaymeProvider) Name() string { return "payme" }

// PaymeAuthorized checks the Basic credential the way Payme sends it.
func PaymeAuthorized(header, key string) bool {
	const scheme = "Basic "
	if key == "" || !strings.HasPrefix(header, scheme) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, scheme))
	if err != nil {
		return false
	}
	want := "Paycom:" + key
	return subtle.ConstantTimeCompare(raw, []byte(want)) == 1
}

// Parse verifies the merchant credential and decodes the JSON-RPC call.
func (p PaymeProvider) Parse(headers http.Header, raw []byte) (Event, error) {
	if !PaymeAuthorized(headers.Get("Authorization"), p.Key) {
		return Event{}, ErrSignature
	}
	var call struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			ID      string            `json:"id"`
			Time    int64             `json:"time"`
			Amount  int64             `json:"amount"`
			Account map[string]string `json:"account"`
		} `json:"params"`
	}
	if err := json.Unmarshal(raw, &call); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if call.Method == "" {
		return Event{}, fmt.Errorf("%w: no method", ErrPayload)
	}
	ev := Event{
		Provider:    "payme",
		AmountMinor: call.Params.Amount,
		Currency:    "UZS",
		TenantID:    strings.TrimSpace(call.Params.Account["tenant_id"]),
	}
	ev.EventID = "payme:" + call.Params.ID
	if call.Params.ID == "" {
		ev.EventID = fmt.Sprintf("payme:rpc:%v", call.ID)
	}
	if call.Params.Time > 0 {
		ev.OccurredAt = time.UnixMilli(call.Params.Time).UTC()
	}
	switch call.Method {
	case "PerformTransaction":
		ev.Type = EventPaymentSucceeded
	case "CancelTransaction":
		ev.Type = EventRefunded
	default:
		ev.Type = EventIgnored
		ev.Detail = call.Method
		return ev, nil
	}
	plan, err := planFor(call.Params.Account["plan"], "", p.Plans, p.DefaultPlan)
	if err != nil {
		ev.Detail = err.Error()
		return ev, nil
	}
	ev.Plan = plan
	return ev, nil
}

// PaylovProvider is the Paylov callback adapter.
type PaylovProvider struct {
	Secret      string
	Plans       map[string]saas.PlanTier
	DefaultPlan saas.PlanTier
	Now         func() time.Time
}

// Name implements Provider.
func (p PaylovProvider) Name() string { return "paylov" }

// Parse verifies X-Paylov-Signature and decodes the callback.
func (p PaylovProvider) Parse(headers http.Header, raw []byte) (Event, error) {
	if err := verifyHMAC(p.Secret, raw, headers.Get("X-Paylov-Signature")); err != nil {
		return Event{}, err
	}
	var payload struct {
		ID       string `json:"id"`
		TenantID string `json:"tenant_id"`
		Plan     string `json:"plan"`
		Status   string `json:"status"`
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if payload.ID == "" {
		return Event{}, fmt.Errorf("%w: no transaction id", ErrPayload)
	}
	ev := Event{
		Provider:    "paylov",
		EventID:     "paylov:" + payload.ID,
		TenantID:    strings.TrimSpace(payload.TenantID),
		AmountMinor: payload.Amount,
		Currency:    strings.ToUpper(payload.Currency),
	}
	switch strings.ToLower(payload.Status) {
	case "paid", "success", "completed":
		ev.Type = EventPaymentSucceeded
	case "cancelled", "canceled":
		ev.Type = EventSubscriptionCancelled
	case "refunded":
		ev.Type = EventRefunded
	default:
		ev.Type = EventIgnored
		ev.Detail = payload.Status
		return ev, nil
	}
	plan, err := planFor(payload.Plan, "", p.Plans, p.DefaultPlan)
	if err != nil {
		ev.Detail = err.Error()
		return ev, nil
	}
	ev.Plan = plan
	return ev, nil
}
