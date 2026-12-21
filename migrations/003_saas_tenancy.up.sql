-- 003_saas_tenancy.up.sql
-- Multi-tenant SaaS control plane (Pillar 5, part A): plan tiers, verified
-- domains, scan jobs, subscriptions and monthly usage counters.
--
-- The base tables mirror migrations/0001_init.sql (the control-plane schema)
-- so this file is safe to apply on its own or after it; every statement is
-- idempotent and the definitions must be kept in sync with 0001 when it
-- changes.

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_tenant ON users(email, tenant_id);

-- API keys are never stored in plaintext: key_hash is SHA-256(hex) of the
-- secret, prefix is the non-secret label the UI shows.
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);

-- Plan tier and lifecycle on the tenant itself.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS plan_tier TEXT NOT NULL DEFAULT 'free';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_plan_tier_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_plan_tier_check
  CHECK (plan_tier IN ('free', 'pro', 'scale', 'enterprise'));

ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

-- Domain ownership proofs (token from internal/saas.Token). One row per
-- domain; verified_at is only set after the DNS TXT or /.well-known proof
-- matched.
CREATE TABLE IF NOT EXISTS verified_domains (
  tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain      TEXT NOT NULL,
  token       TEXT NOT NULL,
  method      TEXT NOT NULL DEFAULT 'dns-txt' CHECK (method IN ('dns-txt', 'well-known')),
  verified_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, domain)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_verified_domains_domain ON verified_domains(domain);

-- Scan jobs: passive, active or intrusive work with its measured RPS.
CREATE TABLE IF NOT EXISTS scan_jobs (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('passive', 'active', 'intrusive')),
  target     TEXT NOT NULL,
  domain     TEXT NOT NULL DEFAULT '',
  rps        INTEGER NOT NULL DEFAULT 0 CHECK (rps >= 0),
  state      TEXT NOT NULL DEFAULT 'queued',
  findings   INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_tenant_created ON scan_jobs(tenant_id, created_at DESC);

-- One subscription row per tenant.
CREATE TABLE IF NOT EXISTS subscriptions (
  tenant_id          TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  plan_tier          TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'pro', 'scale', 'enterprise')),
  status             TEXT NOT NULL DEFAULT 'active',
  provider           TEXT NOT NULL DEFAULT 'none',
  external_id        TEXT NOT NULL DEFAULT '',
  seats              INTEGER NOT NULL DEFAULT 1 CHECK (seats > 0),
  current_period_end TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Monthly usage counters, keyed by tenant and period ("YYYY-MM").
CREATE TABLE IF NOT EXISTS usage_counters (
  tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period        TEXT NOT NULL,
  passive_scans INTEGER NOT NULL DEFAULT 0 CHECK (passive_scans >= 0),
  active_audits INTEGER NOT NULL DEFAULT 0 CHECK (active_audits >= 0),
  requests      BIGINT NOT NULL DEFAULT 0 CHECK (requests >= 0),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, period)
);
