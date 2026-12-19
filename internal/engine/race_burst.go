package engine

// race_burst.go - the `race_burst` scenario step.
//
// One step fires a barrier-synchronized burst of identical transfer requests
// (internal/scanner/racespend) over the engine's own HTTP client, so the
// authorization dial control and the air-gap / circuit-breaker guard apply to
// every request exactly as they do to normal load. A confirmed double-spend,
// overdraft or missing-idempotency breach is reported as a failed step
// (errName), which feeds the error rate the scenario's SLA gate reads.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/racespend"
)

// raceBurstStep executes one burst and maps its outcome onto a stepResult.
func (e *Engine) raceBurstStep(ctx context.Context, fullURL string, step config.Step, vars map[string]string, timeout time.Duration) (stepResult, []byte) {
	headers := make(map[string]string, len(step.Headers))
	for k, v := range step.Headers {
		headers[k] = render(v, vars)
	}
	method := strings.ToUpper(strings.TrimSpace(step.Method))
	if method == "" {
		method = "POST"
	}
	conc := step.RaceConcurrency
	if conc <= 0 {
		conc = 8
	}
	key := render(step.RaceIdempotencyKey, vars)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	rep, err := racespend.Run(ctx, racespend.Config{
		Concurrency:       conc,
		IdempotencyHeader: "Idempotency-Key",
		IdempotencyKey:    key,
		Client:            e.client,
	}, racespend.Request{
		Method:  method,
		URL:     fullURL,
		Headers: headers,
		Body:    []byte(render(step.Body, vars)),
	})
	latency := time.Since(start)

	res := stepResult{latency: latency}
	if len(rep.Attempts) > 0 {
		res.status = rep.Attempts[0].Status
	}
	if err != nil {
		res.errName = "race_burst_error"
		return res, []byte(err.Error())
	}
	raw, _ := json.Marshal(rep)
	if rep.DoubleSpend || rep.Overdraft || rep.IdempotencyMissing {
		// A proven financial race is a scenario failure, not a slow request.
		res.errName = "race_confirmed"
		if len(rep.Findings) > 0 {
			return res, []byte(fmt.Sprintf("%s: %s", rep.Findings[0].Kind, rep.Findings[0].Message))
		}
	}
	return res, raw
}
