package billing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/saas"
)

var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func testStore(t *testing.T) *saas.MemStore {
	t.Helper()
	s := saas.NewMemStore()
	s.Now = func() time.Time { return testNow }
	if _, err := s.Tenants().Create(context.Background(), saas.Tenant{ID: "t1", Name: "Bank", Slug: "bank", Plan: saas.PlanFree}); err != nil {
		t.Fatal(err)
	}
	return s
}

func plan(t *testing.T, s *saas.MemStore, id string) saas.PlanTier {
	t.Helper()
	tenant, err := s.Tenants().Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return tenant.Plan
}

func stripeHeader(secret string, ts time.Time, body []byte) string {
	return fmt.Sprintf("t=%d,v1=%s", ts.Unix(), hmacSHA256Hex(secret, []byte(fmt.Sprintf("%d.%s", ts.Unix(), body))))
}

// -----------------------------------------------------------------------------
// Signature verification
// -----------------------------------------------------------------------------

func TestStripeSignature(t *testing.T) {
	const secret = "whsec_test"
	body := []byte(`{"id":"evt_1"}`)
	good := stripeHeader(secret, testNow, body)
	if err := VerifyStripeSignature(secret, good, body, testNow, 5*time.Minute); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	// Any v1 may match (Stripe rotates secrets by listing both).
	multi := good + ",v1=" + strings.Repeat("0", 64)
	if err := VerifyStripeSignature(secret, multi, body, testNow, 5*time.Minute); err != nil {
		t.Fatalf("multi-signature header rejected: %v", err)
	}
	cases := map[string]struct {
		secret string
		header string
		body   []byte
		at     time.Time
	}{
		"wrong secret":  {"other", good, body, testNow},
		"tampered body": {secret, good, []byte(`{"id":"evt_2"}`), testNow},
		"stale":         {secret, stripeHeader(secret, testNow.Add(-time.Hour), body), body, testNow},
		"future":        {secret, stripeHeader(secret, testNow.Add(time.Hour), body), body, testNow},
		"no timestamp":  {secret, "v1=abc", body, testNow},
		"empty":         {secret, "", body, testNow},
	}
	for name, tc := range cases {
		if err := VerifyStripeSignature(tc.secret, tc.header, tc.body, tc.at, 5*time.Minute); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: err = %v, want ErrSignature", name, err)
		}
	}
}

// -----------------------------------------------------------------------------
// Adapters
// -----------------------------------------------------------------------------

func TestStripeProviderParse(t *testing.T) {
	const secret = "whsec_test"
	p := StripeProvider{
		Secret: secret, Now: func() time.Time { return testNow },
		Plans: map[string]saas.PlanTier{"price_scale": saas.PlanScale},
	}
	body := []byte(`{"id":"evt_9","type":"checkout.session.completed","created":1766000000,
	  "data":{"object":{"metadata":{"tenant_id":"t1"},"amount_total":250000,"currency":"USD","price":{"id":"price_scale"}}}}`)
	headers := http.Header{"Stripe-Signature": {stripeHeader(secret, testNow, body)}}
	ev, err := p.Parse(headers, body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ev.Provider != "stripe" || ev.EventID != "evt_9" || ev.Type != EventPaymentSucceeded {
		t.Fatalf("event = %+v", ev)
	}
	if ev.TenantID != "t1" || ev.Plan != saas.PlanScale || ev.AmountMinor != 250000 || ev.Currency != "USD" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.OccurredAt.IsZero() {
		t.Fatal("no occurred_at")
	}

	// Metadata plan wins over the price map.
	meta := []byte(`{"id":"evt_10","type":"invoice.paid","data":{"object":{"metadata":{"tenant_id":"t1","plan":"pro"},"price":{"id":"price_scale"}}}}`)
	ev, err = p.Parse(http.Header{"Stripe-Signature": {stripeHeader(secret, testNow, meta)}}, meta)
	if err != nil || ev.Plan != saas.PlanPro {
		t.Fatalf("metadata plan = %+v, %v", ev, err)
	}

	// Unknown event types are ignored, not applied.
	ignored := []byte(`{"id":"evt_11","type":"customer.created","data":{"object":{}}}`)
	ev, err = p.Parse(http.Header{"Stripe-Signature": {stripeHeader(secret, testNow, ignored)}}, ignored)
	if err != nil || ev.Type != EventIgnored {
		t.Fatalf("ignored = %+v, %v", ev, err)
	}

	// A bad signature never reaches the payload.
	if _, err := p.Parse(http.Header{"Stripe-Signature": {"t=1,v1=00"}}, body); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad signature err = %v", err)
	}
}

func TestLemonSqueezyProviderParse(t *testing.T) {
	const secret = "ls_secret"
	p := LemonSqueezyProvider{Secret: secret, Plans: map[string]saas.PlanTier{"42": saas.PlanPro}}
	body := []byte(`{"meta":{"event_name":"subscription_payment_success","custom_data":{"tenant_id":"t1"}},
	  "data":{"id":"sub_1","attributes":{"status":"active","total":1999,"currency":"USD","variant_id":42,"created_at":"2026-12-21T00:00:00Z"}}}`)
	headers := http.Header{"X-Signature": {hmacSHA256Hex(secret, body)}}
	ev, err := p.Parse(headers, body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ev.Provider != "lemonsqueezy" || ev.TenantID != "t1" || ev.Plan != saas.PlanPro || ev.Type != EventPaymentSucceeded {
		t.Fatalf("event = %+v", ev)
	}
	if !strings.Contains(ev.EventID, "sub_1") {
		t.Fatalf("event id = %q", ev.EventID)
	}
	// Cancellation maps to the downgrade event.
	cancel := []byte(`{"meta":{"event_name":"subscription_cancelled","custom_data":{"tenant_id":"t1"}},"data":{"id":"sub_1","attributes":{}}}`)
	if ev, err := p.Parse(http.Header{"X-Signature": {hmacSHA256Hex(secret, cancel)}}, cancel); err != nil || ev.Type != EventSubscriptionCancelled {
		t.Fatalf("cancel = %+v, %v", ev, err)
	}
	if _, err := p.Parse(http.Header{"X-Signature": {"00"}}, body); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad signature err = %v", err)
	}
}

func paymeHeaders(key string) http.Header {
	return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("Paycom:"+key))}}
}

func TestPaymeProviderParse(t *testing.T) {
	p := PaymeProvider{Key: "payme_key"}
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"PerformTransaction",
	  "params":{"id":"tx-1","time":1766000000000,"amount":100000,"account":{"tenant_id":"t1","plan":"pro"}}}`)
	ev, err := p.Parse(paymeHeaders("payme_key"), body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ev.Provider != "payme" || ev.EventID != "payme:tx-1" || ev.Type != EventPaymentSucceeded {
		t.Fatalf("event = %+v", ev)
	}
	if ev.TenantID != "t1" || ev.Plan != saas.PlanPro || ev.Currency != "UZS" || ev.AmountMinor != 100000 {
		t.Fatalf("event = %+v", ev)
	}
	// Cancel and check-only.
	cancel := []byte(`{"id":8,"method":"CancelTransaction","params":{"id":"tx-1","account":{"tenant_id":"t1"}}}`)
	if ev, err := p.Parse(paymeHeaders("payme_key"), cancel); err != nil || ev.Type != EventRefunded {
		t.Fatalf("cancel = %+v, %v", ev, err)
	}
	check := []byte(`{"id":9,"method":"CheckPerformTransaction","params":{"id":"tx-1","account":{"tenant_id":"t1"}}}`)
	if ev, err := p.Parse(paymeHeaders("payme_key"), check); err != nil || ev.Type != EventIgnored {
		t.Fatalf("check = %+v, %v", ev, err)
	}
	// Wrong merchant key is a signature failure.
	if _, err := p.Parse(paymeHeaders("wrong"), body); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key err = %v", err)
	}
	if _, err := p.Parse(http.Header{}, body); !errors.Is(err, ErrSignature) {
		t.Fatalf("missing auth err = %v", err)
	}
	if !PaymeAuthorized("Basic "+base64.StdEncoding.EncodeToString([]byte("Paycom:k")), "k") {
		t.Fatal("PaymeAuthorized rejected the right credential")
	}
	if PaymeAuthorized("Bearer k", "k") || PaymeAuthorized("Basic zzz", "k") {
		t.Fatal("PaymeAuthorized accepted a bad credential")
	}
}

func TestPaylovProviderParse(t *testing.T) {
	const secret = "paylov_secret"
	p := PaylovProvider{Secret: secret}
	body := []byte(`{"id":"pl-1","tenant_id":"t1","plan":"scale","status":"paid","amount":5000,"currency":"uzs"}`)
	ev, err := p.Parse(http.Header{"X-Paylov-Signature": {hmacSHA256Hex(secret, body)}}, body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ev.Provider != "paylov" || ev.EventID != "paylov:pl-1" || ev.Plan != saas.PlanScale || ev.Currency != "UZS" || ev.Type != EventPaymentSucceeded {
		t.Fatalf("event = %+v", ev)
	}
	refund := []byte(`{"id":"pl-2","tenant_id":"t1","status":"refunded"}`)
	if ev, err := p.Parse(http.Header{"X-Paylov-Signature": {hmacSHA256Hex(secret, refund)}}, refund); err != nil || ev.Type != EventRefunded {
		t.Fatalf("refund = %+v, %v", ev, err)
	}
	if _, err := p.Parse(http.Header{"X-Paylov-Signature": {"bad"}}, body); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad signature err = %v", err)
	}
}

// -----------------------------------------------------------------------------
// Processor
// -----------------------------------------------------------------------------

func TestProcessorAppliesAndDeduplicates(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	p := NewProcessor(s.Tenants(), s.BillingEvents())
	p.Now = func() time.Time { return testNow }

	ev := Event{Provider: "stripe", EventID: "evt_1", Type: EventPaymentSucceeded, TenantID: "t1", Plan: saas.PlanPro, AmountMinor: 1000, Currency: "USD"}
	out, err := p.Handle(ctx, ev)
	if err != nil || !out.Applied || out.Duplicate {
		t.Fatalf("Handle = %+v, %v", out, err)
	}
	if got := plan(t, s, "t1"); got != saas.PlanPro {
		t.Fatalf("plan = %s, want pro", got)
	}

	// The same delivery again: acknowledged, not re-applied.
	before, _ := s.BillingEvents().ListByTenant(ctx, "t1")
	out, err = p.Handle(ctx, ev)
	if err != nil || !out.Duplicate || out.Applied {
		t.Fatalf("duplicate = %+v, %v", out, err)
	}
	after, _ := s.BillingEvents().ListByTenant(ctx, "t1")
	if len(before) != 1 || len(after) != 1 {
		t.Fatalf("event log = %d then %d rows, want 1", len(before), len(after))
	}

	// A cancellation downgrades to free.
	cancel := Event{Provider: "stripe", EventID: "evt_2", Type: EventSubscriptionCancelled, TenantID: "t1"}
	if out, err := p.Handle(ctx, cancel); err != nil || !out.Applied {
		t.Fatalf("cancel = %+v, %v", out, err)
	}
	if got := plan(t, s, "t1"); got != saas.PlanFree {
		t.Fatalf("plan after cancel = %s, want free", got)
	}
}

func TestProcessorRejectsBadEvents(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	p := NewProcessor(s.Tenants(), s.BillingEvents())
	if _, err := p.Handle(ctx, Event{Provider: "stripe", EventID: "e", Type: EventPaymentSucceeded, TenantID: "t1"}); !errors.Is(err, ErrPlan) {
		t.Fatalf("no plan err = %v", err)
	}
	if _, err := p.Handle(ctx, Event{Provider: "stripe", EventID: "e", Type: EventPaymentSucceeded, Plan: saas.PlanPro}); !errors.Is(err, ErrTenant) {
		t.Fatalf("no tenant err = %v", err)
	}
	if _, err := p.Handle(ctx, Event{Provider: "stripe", Type: EventPaymentSucceeded, TenantID: "t1", Plan: saas.PlanPro}); !errors.Is(err, ErrPayload) {
		t.Fatalf("no event id err = %v", err)
	}
	if _, err := p.Handle(ctx, Event{Provider: "stripe", EventID: "e", Type: EventPaymentSucceeded, TenantID: "missing", Plan: saas.PlanPro}); !errors.Is(err, saas.ErrNotFound) {
		t.Fatalf("unknown tenant err = %v", err)
	}
	// An ignored event changes nothing and is not recorded.
	out, err := p.Handle(ctx, Event{Provider: "stripe", EventID: "e", Type: EventIgnored, Detail: "customer.created"})
	if err != nil || out.Applied || out.Detail != "customer.created" {
		t.Fatalf("ignored = %+v, %v", out, err)
	}
	if events, _ := s.BillingEvents().ListByTenant(ctx, "t1"); len(events) != 0 {
		t.Fatalf("ignored events were recorded: %v", events)
	}
}

// -----------------------------------------------------------------------------
// HTTP handlers
// -----------------------------------------------------------------------------

func newWebhook(t *testing.T) (*Webhook, *saas.MemStore, *httptest.Server) {
	t.Helper()
	s := testStore(t)
	proc := NewProcessor(s.Tenants(), s.BillingEvents())
	proc.Now = func() time.Time { return testNow }
	wh := &Webhook{
		Processor: proc,
		Global: []Provider{
			StripeProvider{Secret: "whsec_test", Now: func() time.Time { return testNow }},
			LemonSqueezyProvider{Secret: "ls_secret"},
		},
		UZ: []Provider{
			PaymeProvider{Key: "payme_key"},
			PaylovProvider{Secret: "paylov_secret"},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/webhooks/billing/global", wh.GlobalHandler())
	mux.HandleFunc("/api/webhooks/billing/uz", wh.UZHandler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return wh, s, srv
}

func post(t *testing.T, url string, headers map[string]string, body []byte) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestGlobalWebhookEndpoint(t *testing.T) {
	_, s, srv := newWebhook(t)
	url := srv.URL + "/api/webhooks/billing/global"
	body := []byte(`{"id":"evt_http_1","type":"checkout.session.completed","data":{"object":{"metadata":{"tenant_id":"t1","plan":"scale"},"amount_total":100,"currency":"USD"}}}`)

	status, out := post(t, url, map[string]string{"Stripe-Signature": stripeHeader("whsec_test", testNow, body)}, body)
	if status != 200 {
		t.Fatalf("status = %d (%v)", status, out)
	}
	if out["applied"] != true || out["plan_tier"] != "scale" {
		t.Fatalf("outcome = %v", out)
	}
	if got := plan(t, s, "t1"); got != saas.PlanScale {
		t.Fatalf("plan = %s", got)
	}

	// Retry: 200 with duplicate=true.
	status, out = post(t, url, map[string]string{"Stripe-Signature": stripeHeader("whsec_test", testNow, body)}, body)
	if status != 200 || out["duplicate"] != true {
		t.Fatalf("retry = %d %v", status, out)
	}

	// Bad signature: 401, nothing applied.
	tampered := []byte(strings.Replace(string(body), "scale", "enterprise", 1))
	status, _ = post(t, url, map[string]string{"Stripe-Signature": stripeHeader("whsec_test", testNow, body)}, tampered)
	if status != http.StatusUnauthorized {
		t.Fatalf("tampered status = %d", status)
	}
	if got := plan(t, s, "t1"); got != saas.PlanScale {
		t.Fatalf("a tampered webhook changed the plan to %s", got)
	}

	// Unknown tenant: 404, a 4xx so the provider stops retrying.
	unknown := []byte(`{"id":"evt_http_2","type":"checkout.session.completed","data":{"object":{"metadata":{"tenant_id":"nope","plan":"pro"}}}}`)
	status, _ = post(t, url, map[string]string{"Stripe-Signature": stripeHeader("whsec_test", testNow, unknown)}, unknown)
	if status != http.StatusNotFound {
		t.Fatalf("unknown tenant status = %d", status)
	}

	// GET is refused.
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", resp.StatusCode)
	}
}

func TestUZWebhookEndpoint(t *testing.T) {
	_, s, srv := newWebhook(t)
	url := srv.URL + "/api/webhooks/billing/uz"

	paymeBody := []byte(`{"jsonrpc":"2.0","id":7,"method":"PerformTransaction","params":{"id":"tx-http-1","amount":100000,"account":{"tenant_id":"t1","plan":"pro"}}}`)
	// Wrong credential: the JSON-RPC error shape, 401.
	status, out := post(t, url, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("Paycom:wrong"))}, paymeBody)
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d", status)
	}
	if _, ok := out["error"]; !ok {
		t.Fatalf("no JSON-RPC error: %v", out)
	}
	// Right credential: result.state.
	status, out = post(t, url, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("Paycom:payme_key"))}, paymeBody)
	if status != 200 {
		t.Fatalf("status = %d (%v)", status, out)
	}
	result, _ := out["result"].(map[string]any)
	if result == nil || result["state"] != float64(2) {
		t.Fatalf("result = %v", out)
	}
	if got := plan(t, s, "t1"); got != saas.PlanPro {
		t.Fatalf("plan = %s", got)
	}

	// Paylov callback.
	paylovBody := []byte(`{"id":"pl-http-1","tenant_id":"t1","plan":"enterprise","status":"paid","amount":1,"currency":"UZS"}`)
	status, out = post(t, url, map[string]string{"X-Paylov-Signature": hmacSHA256Hex("paylov_secret", paylovBody)}, paylovBody)
	if status != 200 || out["plan_tier"] != "enterprise" {
		t.Fatalf("paylov = %d %v", status, out)
	}
	if got := plan(t, s, "t1"); got != saas.PlanEnterprise {
		t.Fatalf("plan = %s", got)
	}
}

func TestWebhookBodyLimit(t *testing.T) {
	_, _, srv := newWebhook(t)
	// Rebuild one handler with a tiny limit.
	wh := &Webhook{Processor: &Processor{}, Global: []Provider{StripeProvider{Secret: "s"}}, MaxBody: 16}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/billing/global", strings.NewReader(strings.Repeat("x", 64)))
	wh.GlobalHandler()(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}

	// Unknown provider: 400.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/billing/global", strings.NewReader("{}"))
	h := &Webhook{Processor: &Processor{}, Global: []Provider{StripeProvider{}, LemonSqueezyProvider{}}}
	h.GlobalHandler()(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown provider status = %d", rec.Code)
	}
	_ = srv
}

func TestBillingEventRepoMemStore(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	repo := s.BillingEvents()
	if has, err := repo.Has(ctx, "stripe", "evt_1"); err != nil || has {
		t.Fatalf("Has before = %v, %v", has, err)
	}
	ev := saas.BillingEvent{Provider: "stripe", EventID: "evt_1", TenantID: "t1", Type: "payment.succeeded", Plan: saas.PlanPro}
	if err := repo.Record(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if has, _ := repo.Has(ctx, "stripe", "evt_1"); !has {
		t.Fatal("recorded event not found")
	}
	if err := repo.Record(ctx, ev); !errors.Is(err, saas.ErrConflict) {
		t.Fatalf("duplicate = %v, want ErrConflict", err)
	}
	if err := repo.Record(ctx, saas.BillingEvent{}); err == nil {
		t.Fatal("empty event accepted")
	}
	list, err := repo.ListByTenant(ctx, "t1")
	if err != nil || len(list) != 1 || list[0].EventID != "evt_1" {
		t.Fatalf("list = %+v, %v", list, err)
	}
}
