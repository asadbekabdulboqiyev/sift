package config

// scenario_secrets.go — resolve secret references in a scenario before a run.
//
// A scenario may name credentials instead of embedding them:
//
//	variables:
//	  api_token: ${vault://secret/data/loadtest#token}
//	steps:
//	  - url: https://api.example.com/login
//	    headers:
//	      Authorization: "Bearer ${vault://secret/data/loadtest#token}"
//
// ResolveScenarioSecrets walks the scenario once, right before execution,
// and replaces every vault:// / env:// reference through the supplied
// resolver. Nothing is written to disk: the resolved values exist only in
// memory for the lifetime of the run.

import (
	"context"
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/secrets"
)

// ScenarioHasSecretRefs reports whether any scenario string carries a secret
// reference. It lets the run path skip resolution entirely when nothing needs
// it (the common offline case).
func ScenarioHasSecretRefs(sc *Scenario) bool {
	if sc == nil {
		return false
	}
	if secrets.IsSecretRef(sc.BaseURL) {
		return true
	}
	for _, v := range sc.Variables {
		if secrets.IsSecretRef(v) {
			return true
		}
	}
	return stepsHaveSecretRefs(sc.Steps)
}

func stepsHaveSecretRefs(steps []Step) bool {
	for _, s := range steps {
		if secrets.IsSecretRef(s.URL) || secrets.IsSecretRef(s.Body) {
			return true
		}
		for _, v := range s.Headers {
			if secrets.IsSecretRef(v) {
				return true
			}
		}
		if stepsHaveSecretRefs(s.Steps) {
			return true
		}
	}
	return false
}

// ResolveScenarioSecrets replaces every secret reference in sc in place.
// A nil resolver is only valid when no reference is present.
func ResolveScenarioSecrets(ctx context.Context, sc *Scenario, r secrets.BytesResolver) error {
	if sc == nil || !ScenarioHasSecretRefs(sc) {
		return nil
	}
	if r == nil {
		return fmt.Errorf("config: scenario contains secret references but no resolver is configured")
	}
	var err error
	if sc.BaseURL, err = secrets.ResolveSecretRefs(ctx, r, sc.BaseURL); err != nil {
		return fmt.Errorf("config: base_url: %w", err)
	}
	for k, v := range sc.Variables {
		if sc.Variables[k], err = secrets.ResolveSecretRefs(ctx, r, v); err != nil {
			return fmt.Errorf("config: variable %q: %w", k, err)
		}
	}
	return resolveStepSecrets(ctx, sc.Steps, r)
}

func resolveStepSecrets(ctx context.Context, steps []Step, r secrets.BytesResolver) error {
	for i := range steps {
		s := &steps[i]
		var err error
		if s.URL, err = secrets.ResolveSecretRefs(ctx, r, s.URL); err != nil {
			return fmt.Errorf("config: step %q url: %w", s.Name, err)
		}
		if s.Body, err = secrets.ResolveSecretRefs(ctx, r, s.Body); err != nil {
			return fmt.Errorf("config: step %q body: %w", s.Name, err)
		}
		for k, v := range s.Headers {
			if s.Headers[k], err = secrets.ResolveSecretRefs(ctx, r, v); err != nil {
				return fmt.Errorf("config: step %q header %q: %w", s.Name, k, err)
			}
		}
		if err := resolveStepSecrets(ctx, s.Steps, r); err != nil {
			return err
		}
	}
	return nil
}
