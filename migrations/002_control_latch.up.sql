-- 002_control_latch.up.sql - shared emergency-stop latch for HA replicas.
-- The dashboard/master also creates this table lazily at runtime, so an
-- existing deployment needs no migration step; this file documents the
-- schema for greenfield installs.
CREATE TABLE IF NOT EXISTS control_latch (
    id         text PRIMARY KEY,
    stopped    boolean NOT NULL DEFAULT false,
    reason     text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);
