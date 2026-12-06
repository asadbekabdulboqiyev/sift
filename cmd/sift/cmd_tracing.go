package main

import (
	"context"
	"fmt"
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/otel"
)

// runOtelConfig merges the OTel environment with the --otel* flags. Flags win
// over the environment so a one-off run can turn tracing on without exporting
// variables, while a deployment can configure it once via OTEL_*.
func runOtelConfig(enabled bool, endpoint string, sample float64) otel.Config {
	cfg := otel.ConfigFromEnv()
	if enabled {
		cfg.Enabled = true
	}
	if endpoint != "" {
		cfg.Endpoint = otel.NormalizeEndpoint(endpoint)
	}
	if sample > 0 {
		cfg.SampleRatio = sample
	}
	return cfg
}

// startTracing installs the OTLP/HTTP tracer when configured and returns the
// provider (nil when tracing is off) plus a shutdown function that flushes
// buffered spans. Callers must run the shutdown before the process exits.
func startTracing(ctx context.Context, cfg otel.Config) (*otel.Provider, func()) {
	if !cfg.Enabled {
		return nil, func() {}
	}
	p, err := otel.Start(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "otel: tracing disabled: %v\n", err)
		return nil, func() {}
	}
	fmt.Fprintf(os.Stderr, "otel: tracing %s -> %s\n", cfg.ServiceName, cfg.Endpoint)
	return p, func() {
		if err := p.Shutdown(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "otel: shutdown: %v\n", err)
		}
	}
}
