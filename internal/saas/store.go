package saas

// store.go - the repository contracts and the API-key rules every backend
// shares.
//
// The plaintext API key exists exactly once: in the response of the call that
// creates it. Both backends only ever receive its SHA-256 hash, so a database
// dump cannot be replayed as a credential.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors shared by every backend.
var (
	// ErrNotFound is returned when a record does not exist.
	ErrNotFound = errors.New("saas: not found")
	// ErrConflict is returned when a unique identity already exists.
	ErrConflict = errors.New("saas: conflict")
	// ErrTenantRequired is returned for an unscoped query: never a wildcard.
	ErrTenantRequired = errors.New("saas: tenant id is required")
	// ErrUnauthorized is returned for an unknown, revoked or expired key.
	ErrUnauthorized = errors.New("saas: api key rejected")
	// ErrInvalidPlan is returned for an unknown plan tier.
	ErrInvalidPlan = errors.New("saas: invalid plan tier")
	// ErrInvalid is returned for malformed input that is not a lookup miss.
	ErrInvalid = errors.New("saas: invalid input")
)

// FieldError names the input a repository rejected.
type FieldError struct {
	Field string
	Err   error
}

// Error implements error.
func (e *FieldError) Error() string { return fmt.Sprintf("saas: %s: %v", e.Field, e.Err) }

// Unwrap exposes the sentinel for errors.Is.
func (e *FieldError) Unwrap() error { return e.Err }

// APIKeyPrefix is the non-secret prefix every key starts with.
const APIKeyPrefix = "sift_"

// HashAPIKey is the only form a key is stored in: lowercase hex SHA-256.
func HashAPIKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// NewAPIKey generates a key and its display prefix. The caller stores the
// hash and shows the plaintext once.
func NewAPIKey() (plaintext, prefix string, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("saas: generate api key: %w", err)
	}
	plaintext = APIKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	prefix = plaintext[:len(APIKeyPrefix)+6]
	return plaintext, prefix, HashAPIKey(plaintext), nil
}

// tenantID validates the tenant scope of a query.
func tenantID(t string) (string, error) {
	t = strings.TrimSpace(t)
	if t == "" {
		return "", ErrTenantRequired
	}
	return t, nil
}

// TenantRepo is the tenant surface.
type TenantRepo interface {
	Create(ctx context.Context, tenant Tenant) (Tenant, error)
	Get(ctx context.Context, id string) (Tenant, error)
	SetPlan(ctx context.Context, id string, plan PlanTier) error
	List(ctx context.Context) ([]Tenant, error)
}

// APIKeyRepo is the credential surface.
type APIKeyRepo interface {
	// Create stores k (k.Hash is already the hash of the plaintext).
	Create(ctx context.Context, k APIKey) (APIKey, error)
	// Authenticate hashes plaintext, rejects unknown/revoked/expired keys and
	// records last_used_at on success.
	Authenticate(ctx context.Context, plaintext string, now time.Time) (APIKey, error)
	Revoke(ctx context.Context, tenantID, id string, at time.Time) error
	ListByTenant(ctx context.Context, tenantID string) ([]APIKey, error)
}

// UsageRepo is the monthly counter surface.
type UsageRepo interface {
	// Increment adds n to one counter of (tenant, period), creating the row
	// on first use, and returns the updated counter.
	Increment(ctx context.Context, tenantID, period string, field UsageField, n int64) (UsageCounter, error)
	Get(ctx context.Context, tenantID, period string) (UsageCounter, error)
}

// DomainRepo is the verified-domain surface.
type DomainRepo interface {
	Upsert(ctx context.Context, d VerifiedDomain) error
	Get(ctx context.Context, domain string) (VerifiedDomain, error)
	MarkVerified(ctx context.Context, tenantID, domain string, at time.Time) error
	ListByTenant(ctx context.Context, tenantID string) ([]VerifiedDomain, error)
}

// Store is the full control-plane surface the quota engine and the access
// gate need.
type Store interface {
	Tenants() TenantRepo
	APIKeys() APIKeyRepo
	Usage() UsageRepo
	Domains() DomainRepo
}
