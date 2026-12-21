package saas

// memstore.go - the in-memory backend.
//
// It is the reference implementation of every repository contract: the same
// test table runs against it and (when a database is reachable) against the
// PostgreSQL store, so a behavior that differs between them is a test
// failure, not a surprise in production.

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemStore is an in-memory Store, safe for concurrent use.
type MemStore struct {
	mu      sync.RWMutex
	tenants map[string]Tenant
	keys    map[string]APIKey // by id
	usage   map[string]UsageCounter
	domains map[string]VerifiedDomain // by domain
	events  map[string]BillingEvent   // by provider|event_id
	badges  map[string]Badge          // by domain
	// Now is the clock used for defaults; tests pin it.
	Now func() time.Time
}

// NewMemStore returns an empty store.
func NewMemStore() *MemStore {
	return &MemStore{
		tenants: map[string]Tenant{},
		keys:    map[string]APIKey{},
		usage:   map[string]UsageCounter{},
		domains: map[string]VerifiedDomain{},
		events:  map[string]BillingEvent{},
		badges:  map[string]Badge{},
		Now:     func() time.Time { return time.Now().UTC() },
	}
}

// Tenants returns the tenant repository.
func (s *MemStore) Tenants() TenantRepo { return memTenants{s} }

// APIKeys returns the credential repository.
func (s *MemStore) APIKeys() APIKeyRepo { return memAPIKeys{s} }

// Usage returns the monthly counter repository.
func (s *MemStore) Usage() UsageRepo { return memUsage{s} }

// Domains returns the verified-domain repository.
func (s *MemStore) Domains() DomainRepo { return memDomains{s} }

// BillingEvents returns the webhook idempotency log.
func (s *MemStore) BillingEvents() BillingEventRepo { return memEvents{s} }

// Badges returns the trust-badge repository.
func (s *MemStore) Badges() BadgeRepo { return memBadges{s} }

// compile-time contract.
var _ Store = (*MemStore)(nil)

// -----------------------------------------------------------------------------
// Tenants
// -----------------------------------------------------------------------------

type memTenants struct{ s *MemStore }

func (r memTenants) Create(_ context.Context, tenant Tenant) (Tenant, error) {
	s := r.s
	if tenant.ID == "" {
		return Tenant{}, &FieldError{Field: "id", Err: ErrInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[tenant.ID]; ok {
		return Tenant{}, ErrConflict
	}
	for _, existing := range s.tenants {
		if existing.Slug == tenant.Slug && tenant.Slug != "" {
			return Tenant{}, ErrConflict
		}
	}
	now := s.Now()
	if tenant.Plan == "" {
		tenant.Plan = PlanFree
	}
	if !tenant.Plan.Valid() {
		return Tenant{}, ErrInvalidPlan
	}
	if tenant.Status == "" {
		tenant.Status = "active"
	}
	if tenant.CreatedAt.IsZero() {
		tenant.CreatedAt = now
	}
	tenant.UpdatedAt = tenant.CreatedAt
	s.tenants[tenant.ID] = tenant
	return tenant, nil
}

func (r memTenants) Get(_ context.Context, id string) (Tenant, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	tenant, ok := r.s.tenants[id]
	if !ok {
		return Tenant{}, ErrNotFound
	}
	return tenant, nil
}

func (r memTenants) SetPlan(_ context.Context, id string, plan PlanTier) error {
	if !plan.Valid() {
		return ErrInvalidPlan
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	tenant, ok := r.s.tenants[id]
	if !ok {
		return ErrNotFound
	}
	tenant.Plan = plan
	tenant.UpdatedAt = r.s.Now()
	r.s.tenants[id] = tenant
	return nil
}

func (r memTenants) List(_ context.Context) ([]Tenant, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	out := make([]Tenant, 0, len(r.s.tenants))
	for _, tenant := range r.s.tenants {
		out = append(out, tenant)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// -----------------------------------------------------------------------------
// API keys
// -----------------------------------------------------------------------------

type memAPIKeys struct{ s *MemStore }

func (r memAPIKeys) Create(_ context.Context, k APIKey) (APIKey, error) {
	s := r.s
	if k.TenantID == "" {
		return APIKey{}, ErrTenantRequired
	}
	if k.ID == "" || k.Hash == "" {
		return APIKey{}, &FieldError{Field: "id/hash", Err: ErrInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[k.TenantID]; !ok {
		return APIKey{}, ErrNotFound
	}
	for _, existing := range s.keys {
		if existing.Hash == k.Hash {
			return APIKey{}, ErrConflict
		}
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = s.Now()
	}
	s.keys[k.ID] = k
	return k, nil
}

func (r memAPIKeys) Authenticate(_ context.Context, plaintext string, now time.Time) (APIKey, error) {
	hash := HashAPIKey(plaintext)
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for id, k := range r.s.keys {
		if k.Hash != hash {
			continue
		}
		if err := k.Usable(now); err != nil {
			return APIKey{}, err
		}
		k.LastUsedAt = &now
		r.s.keys[id] = k
		return k, nil
	}
	return APIKey{}, ErrUnauthorized
}

func (r memAPIKeys) Revoke(_ context.Context, tenantID, id string, at time.Time) error {
	if _, err := tenantIDScope(tenantID); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	k, ok := r.s.keys[id]
	if !ok || k.TenantID != tenantID {
		return ErrNotFound
	}
	k.RevokedAt = &at
	r.s.keys[id] = k
	return nil
}

func (r memAPIKeys) ListByTenant(_ context.Context, tenantID string) ([]APIKey, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	var out []APIKey
	for _, k := range r.s.keys {
		if k.TenantID == tenantID {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// -----------------------------------------------------------------------------
// Usage
// -----------------------------------------------------------------------------

type memUsage struct{ s *MemStore }

func usageKey(tenant, period string) string { return tenant + "|" + period }

func (r memUsage) Increment(_ context.Context, tenant, period string, field UsageField, n int64) (UsageCounter, error) {
	if _, err := tenantIDScope(tenant); err != nil {
		return UsageCounter{}, err
	}
	if period == "" {
		return UsageCounter{}, &FieldError{Field: "period", Err: ErrInvalid}
	}
	if n < 0 {
		return UsageCounter{}, &FieldError{Field: string(field), Err: ErrInvalid}
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	c := r.s.usage[usageKey(tenant, period)]
	c.TenantID, c.Period = tenant, period
	switch field {
	case UsagePassiveScans:
		c.PassiveScans += int(n)
	case UsageActiveAudits:
		c.ActiveAudits += int(n)
	case UsageRequests:
		c.Requests += n
	default:
		return UsageCounter{}, &FieldError{Field: string(field), Err: ErrInvalid}
	}
	c.UpdatedAt = r.s.Now()
	r.s.usage[usageKey(tenant, period)] = c
	return c, nil
}

func (r memUsage) Get(_ context.Context, tenant, period string) (UsageCounter, error) {
	if _, err := tenantIDScope(tenant); err != nil {
		return UsageCounter{}, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	c, ok := r.s.usage[usageKey(tenant, period)]
	if !ok {
		return UsageCounter{TenantID: tenant, Period: period}, nil
	}
	return c, nil
}

// -----------------------------------------------------------------------------
// Domains
// -----------------------------------------------------------------------------

type memDomains struct{ s *MemStore }

func (r memDomains) Upsert(_ context.Context, d VerifiedDomain) error {
	if _, err := tenantIDScope(d.TenantID); err != nil {
		return err
	}
	if d.Domain == "" || d.Token == "" {
		return &FieldError{Field: "domain/token", Err: ErrInvalid}
	}
	if d.Method == "" {
		d.Method = "dns-txt"
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if existing, ok := r.s.domains[d.Domain]; ok && existing.TenantID != d.TenantID {
		return ErrConflict
	}
	if existing, ok := r.s.domains[d.Domain]; ok {
		d.VerifiedAt = existing.VerifiedAt
		d.CreatedAt = existing.CreatedAt
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = r.s.Now()
	}
	r.s.domains[d.Domain] = d
	return nil
}

func (r memDomains) Get(_ context.Context, domain string) (VerifiedDomain, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	d, ok := r.s.domains[domain]
	if !ok {
		return VerifiedDomain{}, ErrNotFound
	}
	return d, nil
}

func (r memDomains) MarkVerified(_ context.Context, tenant, domain string, at time.Time) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	d, ok := r.s.domains[domain]
	if !ok || d.TenantID != tenant {
		return ErrNotFound
	}
	d.VerifiedAt = &at
	r.s.domains[domain] = d
	return nil
}

func (r memDomains) ListByTenant(_ context.Context, tenantID string) ([]VerifiedDomain, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	var out []VerifiedDomain
	for _, d := range r.s.domains {
		if d.TenantID == tenantID {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out, nil
}

// tenantIDScope is the local wrapper so memstore reads naturally.
func tenantIDScope(t string) (string, error) { return tenantID(t) }

// -----------------------------------------------------------------------------
// Billing events
// -----------------------------------------------------------------------------

type memEvents struct{ s *MemStore }

func eventKey(provider, eventID string) string { return provider + "|" + eventID }

func (r memEvents) Has(_ context.Context, provider, eventID string) (bool, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	_, ok := r.s.events[eventKey(provider, eventID)]
	return ok, nil
}

func (r memEvents) Record(_ context.Context, ev BillingEvent) error {
	if ev.Provider == "" || ev.EventID == "" {
		return &FieldError{Field: "provider/event_id", Err: ErrInvalid}
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	key := eventKey(ev.Provider, ev.EventID)
	if _, ok := r.s.events[key]; ok {
		return ErrConflict
	}
	if ev.ReceivedAt.IsZero() {
		ev.ReceivedAt = r.s.Now()
	}
	r.s.events[key] = ev
	return nil
}

func (r memEvents) ListByTenant(_ context.Context, tenantID string) ([]BillingEvent, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	var out []BillingEvent
	for _, ev := range r.s.events {
		if ev.TenantID == tenantID {
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ReceivedAt.Equal(out[j].ReceivedAt) {
			return out[i].ReceivedAt.Before(out[j].ReceivedAt)
		}
		return out[i].EventID < out[j].EventID
	})
	return out, nil
}

// -----------------------------------------------------------------------------
// Badges
// -----------------------------------------------------------------------------

type memBadges struct{ s *MemStore }

func (r memBadges) Upsert(_ context.Context, b Badge) error {
	if b.Domain == "" {
		return &FieldError{Field: "domain", Err: ErrInvalid}
	}
	if _, err := tenantIDScope(b.TenantID); err != nil {
		return err
	}
	if b.Score < 0 || b.Score > 100 {
		return &FieldError{Field: "score", Err: ErrInvalid}
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if b.UpdatedAt.IsZero() {
		b.UpdatedAt = r.s.Now()
	}
	r.s.badges[b.Domain] = b
	return nil
}

func (r memBadges) Get(_ context.Context, domain string) (Badge, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	b, ok := r.s.badges[domain]
	if !ok {
		return Badge{}, ErrNotFound
	}
	return b, nil
}
