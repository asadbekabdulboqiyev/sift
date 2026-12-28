// Package tenant provides helpers for multi-tenancy (tenant context and
// utilities).
package tenant

import (
	"context"
	"errors"
)

type ctxKey struct{}

var key = ctxKey{}

// FromContext returns the tenant ID stored in ctx. Empty string means no tenant.
func FromContext(ctx context.Context) string {
	if v := ctx.Value(key); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// WithContext stores tenantID in ctx.
func WithContext(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, key, tenantID)
}

// ErrNoTenant is returned by Require when ctx carries no tenant.
var ErrNoTenant = errors.New("tenant: no tenant in context")

// Require returns the tenant id stored in ctx, or ErrNoTenant. Handlers that
// touch tenant-scoped data call it instead of trusting an empty string as a
// wildcard.
func Require(ctx context.Context) (string, error) {
	if id := FromContext(ctx); id != "" {
		return id, nil
	}
	return "", ErrNoTenant
}
