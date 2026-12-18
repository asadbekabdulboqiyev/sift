-- 001_init_enterprise.up.sql
-- Enterprise persistence schema for internal/storage (PostgreSQL).
-- Applied by storage.Migrate; every statement is idempotent.

-- 360° audit jobs and their state.
CREATE TABLE IF NOT EXISTS audit_jobs (
  tenant_id   TEXT NOT NULL,
  id          TEXT NOT NULL,
  target_url  TEXT NOT NULL,
  mode        TEXT NOT NULL DEFAULT '',
  state       TEXT NOT NULL DEFAULT '',
  stages      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_audit_jobs_tenant_updated ON audit_jobs (tenant_id, updated_at DESC);

-- Run reports, baselines and issued certificates (immutable).
CREATE TABLE IF NOT EXISTS reports (
  tenant_id   TEXT NOT NULL,
  id          TEXT NOT NULL,
  kind        TEXT NOT NULL,
  name        TEXT NOT NULL DEFAULT '',
  payload     BYTEA NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_reports_tenant_kind ON reports (tenant_id, kind, created_at DESC);

-- Append-only, hash-chained authorization/admin audit trail.
-- entry is the full authz.Entry JSON; (prev_hash, hash) is the chain.
CREATE TABLE IF NOT EXISTS authz_audit (
  tenant_id   TEXT NOT NULL,
  seq         BIGINT NOT NULL,
  entry       JSONB NOT NULL,
  prev_hash   TEXT NOT NULL DEFAULT '',
  hash        TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_authz_audit_tenant_created ON authz_audit (tenant_id, created_at DESC);

-- RFC 6962 transparency log: leaves, compact tree state, signed heads.
CREATE TABLE IF NOT EXISTS translog_leaves (
  tenant_id   TEXT NOT NULL,
  log_id      TEXT NOT NULL,
  idx         BIGINT NOT NULL,
  leaf_hash   BYTEA NOT NULL,
  data        BYTEA NOT NULL,
  appended_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, log_id, idx)
);

CREATE TABLE IF NOT EXISTS translog_logs (
  tenant_id   TEXT NOT NULL,
  log_id      TEXT NOT NULL,
  size        BIGINT NOT NULL DEFAULT 0 CHECK (size >= 0),
  peaks       JSONB NOT NULL DEFAULT '{"size":0,"peaks":[]}'::jsonb,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, log_id)
);

CREATE TABLE IF NOT EXISTS translog_heads (
  tenant_id   TEXT NOT NULL,
  log_id      TEXT NOT NULL,
  tree_size   BIGINT NOT NULL CHECK (tree_size >= 0),
  root_hash   BYTEA NOT NULL,
  ts          TIMESTAMPTZ NOT NULL,
  signature   BYTEA NOT NULL,
  signer_key  BYTEA NOT NULL,
  PRIMARY KEY (tenant_id, log_id, tree_size)
);
