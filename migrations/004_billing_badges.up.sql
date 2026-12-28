-- 004_billing_badges.up.sql
-- Part B of the SaaS control plane: the billing webhook idempotency log and
-- the public trust-badge data. Idempotent like every migration here.

-- One row per processed provider event; (provider, event_id) is the
-- idempotency key a retried webhook collides with.
CREATE TABLE IF NOT EXISTS billing_events (
  provider     TEXT NOT NULL,
  event_id     TEXT NOT NULL,
  tenant_id    TEXT NOT NULL DEFAULT '',
  type         TEXT NOT NULL DEFAULT '',
  plan_tier    TEXT NOT NULL DEFAULT '',
  amount_minor BIGINT NOT NULL DEFAULT 0,
  currency     TEXT NOT NULL DEFAULT '',
  received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, event_id)
);
CREATE INDEX IF NOT EXISTS idx_billing_events_tenant ON billing_events(tenant_id, received_at DESC);

-- The "Verified by Sift" badge: one row per domain, written by the audit
-- pipeline after a verified run and read by GET /api/badge/<domain>.svg.
-- expires_at makes a stale score disappear instead of staying green.
CREATE TABLE IF NOT EXISTS domain_badges (
  domain           TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  resilience_score INTEGER NOT NULL CHECK (resilience_score BETWEEN 0 AND 100),
  max_tested_rps   BIGINT NOT NULL DEFAULT 0 CHECK (max_tested_rps >= 0),
  grade            TEXT NOT NULL DEFAULT '',
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at       TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_badges_tenant ON domain_badges(tenant_id);
