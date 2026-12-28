package alerting

// env.go - environment configuration for deployments.
//
// The dashboard binary wires alerting from the environment so no secret ever
// lands in process argv:
//
//	SIFT_SMTP_ADDR=relay.bank.internal:587     internal SMTP relay (STARTTLS)
//	SIFT_SMTP_FROM=sift@bank.internal
//	SIFT_ALERT_TO=soc@bank.internal,ciso@bank.internal
//	SIFT_SMTP_USERNAME / SIFT_SMTP_PASSWORD    optional AUTH PLAIN (TLS only)
//	SIFT_SMTP_TLS=starttls|implicit|none
//	SIFT_SMTP_INSECURE=1                       air-gapped private CA only
//	SIFT_ALERT_WEBHOOK_URL=https://soc.bank.internal/hooks/sift
//	SIFT_ALERT_WEBHOOK_SECRET=<shared HMAC key>
//
// No transport configured means nil: the caller simply does not enable
// alerting, and every Enqueue stays a no-op.

import (
	"log"
	"os"
	"strings"
)

// FromEnv builds a Dispatcher from the environment, or nil when neither SMTP
// nor a webhook is configured. A misconfigured transport is logged and
// skipped instead of preventing startup: an alerting channel must never take
// the dashboard down.
func FromEnv() *Dispatcher {
	notifiers := make([]Notifier, 0, 2)

	if addr := strings.TrimSpace(os.Getenv("SIFT_SMTP_ADDR")); addr != "" {
		n, err := NewSMTPNotifier(SMTPConfig{
			Addr:               addr,
			From:               strings.TrimSpace(os.Getenv("SIFT_SMTP_FROM")),
			To:                 splitList(os.Getenv("SIFT_ALERT_TO")),
			SubjectPrefix:      os.Getenv("SIFT_ALERT_SUBJECT_PREFIX"),
			Username:           os.Getenv("SIFT_SMTP_USERNAME"),
			Password:           os.Getenv("SIFT_SMTP_PASSWORD"),
			TLS:                os.Getenv("SIFT_SMTP_TLS"),
			InsecureSkipVerify: envBool("SIFT_SMTP_INSECURE"),
		})
		if err != nil {
			log.Printf("alerting: smtp transport disabled: %v", err)
		} else {
			notifiers = append(notifiers, n)
		}
	}

	if u := strings.TrimSpace(os.Getenv("SIFT_ALERT_WEBHOOK_URL")); u != "" {
		n, err := NewWebhookNotifier(WebhookConfig{
			URL:    u,
			Secret: []byte(os.Getenv("SIFT_ALERT_WEBHOOK_SECRET")),
		})
		if err != nil {
			log.Printf("alerting: webhook transport disabled: %v", err)
		} else {
			notifiers = append(notifiers, n)
		}
	}

	if len(notifiers) == 0 {
		return nil
	}
	return NewDispatcher(0, notifiers...)
}

// splitList splits a comma-separated list, dropping empty entries.
func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// envBool parses the conventional true values of a flag-like env var.
func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Wait blocks until the configured dispatcher has delivered everything
// already queued. Call it after cancelling the dispatcher's context.
func Wait() {
	defaultMu.RLock()
	d := Default
	defaultMu.RUnlock()
	if d != nil {
		d.Wait()
	}
}
