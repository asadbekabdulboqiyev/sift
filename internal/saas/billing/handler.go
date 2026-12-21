package billing

// handler.go - the webhook HTTP surface.
//
//	POST /api/webhooks/billing/global   Stripe, Lemon Squeezy
//	POST /api/webhooks/billing/uz       Payme (JSON-RPC), Paylov
//
// The handler reads a bounded body, picks the provider from the signature
// headers (or ?provider= for a self-hosted setup), verifies and decodes,
// applies the event, and answers in the provider's expected shape. Status
// codes are the retry contract: 2xx stops the provider's retries, 5xx asks for
// one, 4xx means the delivery is broken and retrying will not help.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/saas"
)

// MaxWebhookBody bounds one webhook body.
const MaxWebhookBody = 1 << 20

// Webhook serves the two billing routes.
type Webhook struct {
	Processor *Processor
	Global    []Provider
	UZ        []Provider
	MaxBody   int64
}

// GlobalHandler serves /api/webhooks/billing/global.
func (h *Webhook) GlobalHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, h.Global, func(hd http.Header) string {
			switch {
			case hd.Get("Stripe-Signature") != "":
				return "stripe"
			case hd.Get("X-Signature") != "":
				return "lemonsqueezy"
			}
			return ""
		})
	}
}

// UZHandler serves /api/webhooks/billing/uz.
func (h *Webhook) UZHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, h.UZ, func(hd http.Header) string {
			switch {
			case strings.HasPrefix(hd.Get("Authorization"), "Basic "):
				return "payme"
			case hd.Get("X-Paylov-Signature") != "":
				return "paylov"
			}
			return ""
		})
	}
}

// maxBody is the configured limit or the default.
func (h *Webhook) maxBody() int64 {
	if h.MaxBody > 0 {
		return h.MaxBody
	}
	return MaxWebhookBody
}

func pickProvider(providers []Provider, r *http.Request, byHeader func(http.Header) string) Provider {
	want := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if want == "" {
		want = byHeader(r.Header)
	}
	for _, p := range providers {
		if p.Name() == want {
			return p
		}
	}
	if len(providers) == 1 && want == "" {
		return providers[0]
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// serve is the shared body of both routes.
func (h *Webhook) serve(w http.ResponseWriter, r *http.Request, providers []Provider, byHeader func(http.Header) string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	provider := pickProvider(providers, r, byHeader)
	if provider == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown or missing billing provider"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, h.maxBody()+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body"})
		return
	}
	if int64(len(raw)) > h.maxBody() {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "webhook body too large"})
		return
	}

	ev, err := provider.Parse(r.Header, raw)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrSignature) {
			status = http.StatusUnauthorized
		}
		if provider.Name() == "payme" && status == http.StatusUnauthorized {
			writeJSON(w, status, map[string]any{"error": map[string]any{"code": -32504, "message": "Authorization failed"}})
			return
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	out, err := h.Processor.Handle(r.Context(), ev)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrTenant), errors.Is(err, ErrPlan):
			status = http.StatusUnprocessableEntity
		case errors.Is(err, saas.ErrNotFound):
			status = http.StatusNotFound
		}
		if provider.Name() == "payme" {
			writeJSON(w, status, map[string]any{"error": map[string]any{"code": -31008, "message": err.Error()}})
			return
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	if provider.Name() == "payme" {
		writeJSON(w, http.StatusOK, map[string]any{"result": map[string]any{
			"state": 2, "event_id": out.EventID, "duplicate": out.Duplicate,
		}})
		return
	}
	writeJSON(w, http.StatusOK, out)
}
