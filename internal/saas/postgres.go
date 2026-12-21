package saas

// postgres.go - the PostgreSQL backend (pgx/v5).
//
// Every statement is parameterized and every tenant-scoped query carries
// tenant_id as a predicate. Table/column names are compile-time constants; the
// only dynamic identifier is the usage counter column, chosen by a closed
// switch over UsageField, never from input.
//
// Error mapping: pgx.ErrNoRows -> ErrNotFound, unique violation -> ErrConflict,
// foreign-key violation -> ErrNotFound (the referenced tenant/user is gone).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGStore is the PostgreSQL-backed Store.
type PGStore struct{ pool *pgxpool.Pool }

// NewPGStore wraps an existing pool (the caller owns its lifecycle).
func NewPGStore(pool *pgxpool.Pool) (*PGStore, error) {
	if pool == nil {
		return nil, errors.New("saas: nil pgx pool")
	}
	return &PGStore{pool: pool}, nil
}

// Pool exposes the connection pool (migrations, health checks).
func (s *PGStore) Pool() *pgxpool.Pool { return s.pool }

// Tenants returns the tenant repository.
func (s *PGStore) Tenants() TenantRepo { return pgTenants{s.pool} }

// APIKeys returns the credential repository.
func (s *PGStore) APIKeys() APIKeyRepo { return pgAPIKeys{s.pool} }

// Usage returns the monthly counter repository.
func (s *PGStore) Usage() UsageRepo { return pgUsage{s.pool} }

// Domains returns the verified-domain repository.
func (s *PGStore) Domains() DomainRepo { return pgDomains{s.pool} }

var _ Store = (*PGStore)(nil)

// mapPGErr translates pgx/pgconn errors into the package sentinels.
func mapPGErr(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}
	var pge *pgconn.PgError
	if errors.As(err, &pge) {
		switch pge.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%s: %w", op, ErrConflict)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%s: %w", op, ErrNotFound)
		case "23514": // check_violation
			return fmt.Errorf("%s: %w: %v", op, ErrInvalid, err)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

func tsOrNil(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// -----------------------------------------------------------------------------
// Tenants
// -----------------------------------------------------------------------------

type pgTenants struct{ pool *pgxpool.Pool }

const tenantCols = `id, name, slug, plan_tier, status, created_at, updated_at`

func scanTenant(row pgx.Row) (Tenant, error) {
	var t Tenant
	var plan string
	err := row.Scan(&t.ID, &t.Name, &t.Slug, &plan, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	t.Plan = PlanTier(plan)
	return t, err
}

func (r pgTenants) Create(ctx context.Context, tenant Tenant) (Tenant, error) {
	if tenant.ID == "" {
		return Tenant{}, &FieldError{Field: "id", Err: ErrInvalid}
	}
	if tenant.Plan == "" {
		tenant.Plan = PlanFree
	}
	if !tenant.Plan.Valid() {
		return Tenant{}, ErrInvalidPlan
	}
	if tenant.Status == "" {
		tenant.Status = "active"
	}
	const q = `INSERT INTO tenants (id, name, slug, plan_tier, status, created_at, updated_at)
	           VALUES ($1, $2, $3, $4, $5, COALESCE($6, now()), COALESCE($6, now()))
	           RETURNING ` + tenantCols
	out, err := scanTenant(r.pool.QueryRow(ctx, q, tenant.ID, tenant.Name, tenant.Slug, string(tenant.Plan), tenant.Status, tsOrNil(tenant.CreatedAt)))
	if err != nil {
		return Tenant{}, mapPGErr("create tenant", err)
	}
	return out, nil
}

func (r pgTenants) Get(ctx context.Context, id string) (Tenant, error) {
	out, err := scanTenant(r.pool.QueryRow(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id = $1`, id))
	if err != nil {
		return Tenant{}, mapPGErr("get tenant", err)
	}
	return out, nil
}

func (r pgTenants) SetPlan(ctx context.Context, id string, plan PlanTier) error {
	if !plan.Valid() {
		return ErrInvalidPlan
	}
	tag, err := r.pool.Exec(ctx, `UPDATE tenants SET plan_tier = $2, updated_at = now() WHERE id = $1`, id, string(plan))
	if err != nil {
		return mapPGErr("set tenant plan", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("set tenant plan: %w", ErrNotFound)
	}
	return nil
}

func (r pgTenants) List(ctx context.Context) ([]Tenant, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+tenantCols+` FROM tenants ORDER BY id`)
	if err != nil {
		return nil, mapPGErr("list tenants", err)
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		tenant, err := scanTenant(rows)
		if err != nil {
			return nil, mapPGErr("list tenants", err)
		}
		out = append(out, tenant)
	}
	return out, mapPGErr("list tenants", rows.Err())
}

// -----------------------------------------------------------------------------
// API keys
// -----------------------------------------------------------------------------

type pgAPIKeys struct{ pool *pgxpool.Pool }

const apiKeyCols = `id, tenant_id, user_id, name, prefix, key_hash, expires_at, revoked_at, last_used_at, created_at` // #nosec G101 -- SQL column list, not a credential

func scanAPIKey(row pgx.Row) (APIKey, error) {
	var k APIKey
	err := row.Scan(&k.ID, &k.TenantID, &k.UserID, &k.Name, &k.Prefix, &k.Hash,
		&k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedAt)
	return k, err
}

func (r pgAPIKeys) Create(ctx context.Context, k APIKey) (APIKey, error) {
	if k.TenantID == "" {
		return APIKey{}, ErrTenantRequired
	}
	if k.ID == "" || k.Hash == "" {
		return APIKey{}, &FieldError{Field: "id/hash", Err: ErrInvalid}
	}
	const q = `INSERT INTO api_keys (id, tenant_id, user_id, name, prefix, key_hash, expires_at, revoked_at, created_at)
	           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9, now()))
	           RETURNING ` + apiKeyCols
	out, err := scanAPIKey(r.pool.QueryRow(ctx, q, k.ID, k.TenantID, k.UserID, k.Name, k.Prefix, k.Hash,
		k.ExpiresAt, k.RevokedAt, tsOrNil(k.CreatedAt)))
	if err != nil {
		return APIKey{}, mapPGErr("create api key", err)
	}
	return out, nil
}

func (r pgAPIKeys) Authenticate(ctx context.Context, plaintext string, now time.Time) (APIKey, error) {
	const q = `SELECT ` + apiKeyCols + ` FROM api_keys WHERE key_hash = $1`
	k, err := scanAPIKey(r.pool.QueryRow(ctx, q, HashAPIKey(plaintext)))
	if errors.Is(err, pgx.ErrNoRows) {
		// Same answer as the in-memory backend: an unknown secret is rejected,
		// not "not found" (which would leak whether a hash exists).
		return APIKey{}, ErrUnauthorized
	}
	if err != nil {
		return APIKey{}, mapPGErr("authenticate api key", err)
	}
	if err := k.Usable(now); err != nil {
		return APIKey{}, err
	}
	const touch = `UPDATE api_keys SET last_used_at = $2 WHERE id = $1`
	if _, err := r.pool.Exec(ctx, touch, k.ID, now); err != nil {
		return APIKey{}, mapPGErr("touch api key", err)
	}
	k.LastUsedAt = &now
	return k, nil
}

func (r pgAPIKeys) Revoke(ctx context.Context, tenantID, id string, at time.Time) error {
	if _, err := tenantIDScope(tenantID); err != nil {
		return err
	}
	tag, err := r.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, id, at)
	if err != nil {
		return mapPGErr("revoke api key", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("revoke api key: %w", ErrNotFound)
	}
	return nil
}

func (r pgAPIKeys) ListByTenant(ctx context.Context, tenantID string) ([]APIKey, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	rows, err := r.pool.Query(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE tenant_id = $1 ORDER BY id`, tenantID)
	if err != nil {
		return nil, mapPGErr("list api keys", err)
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, mapPGErr("list api keys", err)
		}
		out = append(out, k)
	}
	return out, mapPGErr("list api keys", rows.Err())
}

// -----------------------------------------------------------------------------
// Usage
// -----------------------------------------------------------------------------

type pgUsage struct{ pool *pgxpool.Pool }

const usageCols = `tenant_id, period, passive_scans, active_audits, requests, updated_at`

func scanUsage(row pgx.Row) (UsageCounter, error) {
	var c UsageCounter
	err := row.Scan(&c.TenantID, &c.Period, &c.PassiveScans, &c.ActiveAudits, &c.Requests, &c.UpdatedAt)
	return c, err
}

// usageColumn is the closed switch that keeps SQL identifiers out of input.
func usageColumn(field UsageField) (string, error) {
	switch field {
	case UsagePassiveScans:
		return "passive_scans", nil
	case UsageActiveAudits:
		return "active_audits", nil
	case UsageRequests:
		return "requests", nil
	}
	return "", &FieldError{Field: string(field), Err: ErrInvalid}
}

func (r pgUsage) Increment(ctx context.Context, tenant, period string, field UsageField, n int64) (UsageCounter, error) {
	if _, err := tenantIDScope(tenant); err != nil {
		return UsageCounter{}, err
	}
	if period == "" {
		return UsageCounter{}, &FieldError{Field: "period", Err: ErrInvalid}
	}
	if n < 0 {
		return UsageCounter{}, &FieldError{Field: string(field), Err: ErrInvalid}
	}
	col, err := usageColumn(field)
	if err != nil {
		return UsageCounter{}, err
	}
	q := `INSERT INTO usage_counters (tenant_id, period, ` + col + `)
	      VALUES ($1, $2, $3)
	      ON CONFLICT (tenant_id, period) DO UPDATE
	        SET ` + col + ` = usage_counters.` + col + ` + EXCLUDED.` + col + `, updated_at = now()
	      RETURNING ` + usageCols
	out, err := scanUsage(r.pool.QueryRow(ctx, q, tenant, period, n))
	if err != nil {
		return UsageCounter{}, mapPGErr("increment usage", err)
	}
	return out, nil
}

func (r pgUsage) Get(ctx context.Context, tenant, period string) (UsageCounter, error) {
	if _, err := tenantIDScope(tenant); err != nil {
		return UsageCounter{}, err
	}
	c, err := scanUsage(r.pool.QueryRow(ctx, `SELECT `+usageCols+` FROM usage_counters WHERE tenant_id = $1 AND period = $2`, tenant, period))
	if errors.Is(err, pgx.ErrNoRows) {
		return UsageCounter{TenantID: tenant, Period: period}, nil
	}
	if err != nil {
		return UsageCounter{}, mapPGErr("get usage", err)
	}
	return c, nil
}

// -----------------------------------------------------------------------------
// Domains
// -----------------------------------------------------------------------------

type pgDomains struct{ pool *pgxpool.Pool }

const domainCols = `tenant_id, domain, token, method, verified_at, created_at`

func scanDomain(row pgx.Row) (VerifiedDomain, error) {
	var d VerifiedDomain
	err := row.Scan(&d.TenantID, &d.Domain, &d.Token, &d.Method, &d.VerifiedAt, &d.CreatedAt)
	return d, err
}

func (r pgDomains) Upsert(ctx context.Context, d VerifiedDomain) error {
	if _, err := tenantIDScope(d.TenantID); err != nil {
		return err
	}
	if d.Domain == "" || d.Token == "" {
		return &FieldError{Field: "domain/token", Err: ErrInvalid}
	}
	if d.Method == "" {
		d.Method = "dns-txt"
	}
	const q = `INSERT INTO verified_domains (tenant_id, domain, token, method, verified_at, created_at)
	           VALUES ($1, $2, $3, $4, $5, COALESCE($6, now()))
	           ON CONFLICT (tenant_id, domain) DO UPDATE
	             SET token = EXCLUDED.token, method = EXCLUDED.method,
	                 verified_at = COALESCE(verified_domains.verified_at, EXCLUDED.verified_at)`
	_, err := r.pool.Exec(ctx, q, d.TenantID, d.Domain, d.Token, d.Method, d.VerifiedAt, tsOrNil(d.CreatedAt))
	return mapPGErr("upsert domain", err)
}

func (r pgDomains) Get(ctx context.Context, domain string) (VerifiedDomain, error) {
	out, err := scanDomain(r.pool.QueryRow(ctx, `SELECT `+domainCols+` FROM verified_domains WHERE domain = $1`, domain))
	if err != nil {
		return VerifiedDomain{}, mapPGErr("get domain", err)
	}
	return out, nil
}

func (r pgDomains) MarkVerified(ctx context.Context, tenant, domain string, at time.Time) error {
	tag, err := r.pool.Exec(ctx, `UPDATE verified_domains SET verified_at = $3 WHERE tenant_id = $1 AND domain = $2`, tenant, domain, at)
	if err != nil {
		return mapPGErr("mark domain verified", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("mark domain verified: %w", ErrNotFound)
	}
	return nil
}

func (r pgDomains) ListByTenant(ctx context.Context, tenantID string) ([]VerifiedDomain, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	rows, err := r.pool.Query(ctx, `SELECT `+domainCols+` FROM verified_domains WHERE tenant_id = $1 ORDER BY domain`, tenantID)
	if err != nil {
		return nil, mapPGErr("list domains", err)
	}
	defer rows.Close()
	var out []VerifiedDomain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, mapPGErr("list domains", err)
		}
		out = append(out, d)
	}
	return out, mapPGErr("list domains", rows.Err())
}

// -----------------------------------------------------------------------------
// Scan jobs and subscriptions (not part of the Store interface)
// -----------------------------------------------------------------------------

// CreateScanJob inserts one job.
func (s *PGStore) CreateScanJob(ctx context.Context, j ScanJob) (ScanJob, error) {
	if j.TenantID == "" {
		return ScanJob{}, ErrTenantRequired
	}
	if j.State == "" {
		j.State = "queued"
	}
	const q = `INSERT INTO scan_jobs (id, tenant_id, kind, target, domain, rps, state, findings, created_at, updated_at)
	           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9, now()), COALESCE($9, now()))
	           RETURNING id, tenant_id, kind, target, domain, rps, state, findings, created_at, updated_at`
	var out ScanJob
	var kind string
	err := s.pool.QueryRow(ctx, q, j.ID, j.TenantID, string(j.Kind), j.Target, j.Domain, j.RPS, j.State, j.Findings, tsOrNil(j.CreatedAt)).
		Scan(&out.ID, &out.TenantID, &kind, &out.Target, &out.Domain, &out.RPS, &out.State, &out.Findings, &out.CreatedAt, &out.UpdatedAt)
	out.Kind = OperationKind(kind)
	if err != nil {
		return ScanJob{}, mapPGErr("create scan job", err)
	}
	return out, nil
}

// ListScanJobs returns a tenant's jobs, newest first.
func (s *PGStore) ListScanJobs(ctx context.Context, tenantID string, limit int) ([]ScanJob, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id, tenant_id, kind, target, domain, rps, state, findings, created_at, updated_at
	                               FROM scan_jobs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, mapPGErr("list scan jobs", err)
	}
	defer rows.Close()
	var out []ScanJob
	for rows.Next() {
		var j ScanJob
		var kind string
		if err := rows.Scan(&j.ID, &j.TenantID, &kind, &j.Target, &j.Domain, &j.RPS, &j.State, &j.Findings, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, mapPGErr("list scan jobs", err)
		}
		j.Kind = OperationKind(kind)
		out = append(out, j)
	}
	return out, mapPGErr("list scan jobs", rows.Err())
}

// UpsertSubscription writes the tenant's subscription row.
func (s *PGStore) UpsertSubscription(ctx context.Context, sub Subscription) (Subscription, error) {
	if _, err := tenantIDScope(sub.TenantID); err != nil {
		return Subscription{}, err
	}
	if !sub.Plan.Valid() {
		return Subscription{}, ErrInvalidPlan
	}
	if sub.Seats <= 0 {
		sub.Seats = 1
	}
	if sub.Status == "" {
		sub.Status = "active"
	}
	if sub.Provider == "" {
		sub.Provider = "none"
	}
	const q = `INSERT INTO subscriptions (tenant_id, plan_tier, status, provider, external_id, seats, current_period_end)
	           VALUES ($1, $2, $3, $4, $5, $6, $7)
	           ON CONFLICT (tenant_id) DO UPDATE
	             SET plan_tier = EXCLUDED.plan_tier, status = EXCLUDED.status,
	                 provider = EXCLUDED.provider, external_id = EXCLUDED.external_id,
	                 seats = EXCLUDED.seats, current_period_end = EXCLUDED.current_period_end,
	                 updated_at = now()
	           RETURNING tenant_id, plan_tier, status, provider, external_id, seats, current_period_end, created_at, updated_at`
	var out Subscription
	var plan string
	err := s.pool.QueryRow(ctx, q, sub.TenantID, string(sub.Plan), sub.Status, sub.Provider, sub.ExternalID, sub.Seats, sub.CurrentPeriodEnd).
		Scan(&out.TenantID, &plan, &out.Status, &out.Provider, &out.ExternalID, &out.Seats, &out.CurrentPeriodEnd, &out.CreatedAt, &out.UpdatedAt)
	out.Plan = PlanTier(plan)
	if err != nil {
		return Subscription{}, mapPGErr("upsert subscription", err)
	}
	return out, nil
}

// GetSubscription returns one tenant's subscription.
func (s *PGStore) GetSubscription(ctx context.Context, tenantID string) (Subscription, error) {
	const q = `SELECT tenant_id, plan_tier, status, provider, external_id, seats, current_period_end, created_at, updated_at
	           FROM subscriptions WHERE tenant_id = $1`
	var out Subscription
	var plan string
	err := s.pool.QueryRow(ctx, q, tenantID).
		Scan(&out.TenantID, &plan, &out.Status, &out.Provider, &out.ExternalID, &out.Seats, &out.CurrentPeriodEnd, &out.CreatedAt, &out.UpdatedAt)
	out.Plan = PlanTier(plan)
	if err != nil {
		return Subscription{}, mapPGErr("get subscription", err)
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// Billing events and badges
// -----------------------------------------------------------------------------

// BillingEvents returns the webhook idempotency log.
func (s *PGStore) BillingEvents() BillingEventRepo { return pgEvents{s.pool} }

// Badges returns the trust-badge repository.
func (s *PGStore) Badges() BadgeRepo { return pgBadges{s.pool} }

type pgEvents struct{ pool *pgxpool.Pool }

func (r pgEvents) Has(ctx context.Context, provider, eventID string) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM billing_events WHERE provider = $1 AND event_id = $2)`,
		provider, eventID).Scan(&exists)
	if err != nil {
		return false, mapPGErr("billing event exists", err)
	}
	return exists, nil
}

func (r pgEvents) Record(ctx context.Context, ev BillingEvent) error {
	if ev.Provider == "" || ev.EventID == "" {
		return &FieldError{Field: "provider/event_id", Err: ErrInvalid}
	}
	received := ev.ReceivedAt
	if received.IsZero() {
		received = time.Now().UTC()
	}
	const q = `INSERT INTO billing_events (provider, event_id, tenant_id, type, plan_tier, amount_minor, currency, received_at)
	           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err := r.pool.Exec(ctx, q, ev.Provider, ev.EventID, ev.TenantID, ev.Type, string(ev.Plan), ev.AmountMinor, ev.Currency, received)
	return mapPGErr("record billing event", err)
}

func (r pgEvents) ListByTenant(ctx context.Context, tenantID string) ([]BillingEvent, error) {
	if _, err := tenantIDScope(tenantID); err != nil {
		return nil, err
	}
	rows, err := r.pool.Query(ctx, `SELECT provider, event_id, tenant_id, type, plan_tier, amount_minor, currency, received_at
	                                FROM billing_events WHERE tenant_id = $1 ORDER BY received_at, event_id`, tenantID)
	if err != nil {
		return nil, mapPGErr("list billing events", err)
	}
	defer rows.Close()
	var out []BillingEvent
	for rows.Next() {
		var ev BillingEvent
		var plan string
		if err := rows.Scan(&ev.Provider, &ev.EventID, &ev.TenantID, &ev.Type, &plan, &ev.AmountMinor, &ev.Currency, &ev.ReceivedAt); err != nil {
			return nil, mapPGErr("list billing events", err)
		}
		ev.Plan = PlanTier(plan)
		out = append(out, ev)
	}
	return out, mapPGErr("list billing events", rows.Err())
}

type pgBadges struct{ pool *pgxpool.Pool }

func (r pgBadges) Upsert(ctx context.Context, b Badge) error {
	if b.Domain == "" {
		return &FieldError{Field: "domain", Err: ErrInvalid}
	}
	if _, err := tenantIDScope(b.TenantID); err != nil {
		return err
	}
	if b.Score < 0 || b.Score > 100 {
		return &FieldError{Field: "score", Err: ErrInvalid}
	}
	const q = `INSERT INTO domain_badges (domain, tenant_id, resilience_score, max_tested_rps, grade, updated_at, expires_at)
	           VALUES ($1, $2, $3, $4, $5, COALESCE($6, now()), $7)
	           ON CONFLICT (domain) DO UPDATE
	             SET tenant_id = EXCLUDED.tenant_id, resilience_score = EXCLUDED.resilience_score,
	                 max_tested_rps = EXCLUDED.max_tested_rps, grade = EXCLUDED.grade,
	                 updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at`
	_, err := r.pool.Exec(ctx, q, b.Domain, b.TenantID, b.Score, b.MaxRPS, b.Grade, tsOrNil(b.UpdatedAt), b.ExpiresAt)
	return mapPGErr("upsert badge", err)
}

func (r pgBadges) Get(ctx context.Context, domain string) (Badge, error) {
	const q = `SELECT domain, tenant_id, resilience_score, max_tested_rps, grade, updated_at, expires_at
	           FROM domain_badges WHERE domain = $1`
	var b Badge
	err := r.pool.QueryRow(ctx, q, domain).
		Scan(&b.Domain, &b.TenantID, &b.Score, &b.MaxRPS, &b.Grade, &b.UpdatedAt, &b.ExpiresAt)
	if err != nil {
		return Badge{}, mapPGErr("get badge", err)
	}
	return b, nil
}
