-- 003_saas_tenancy.down.sql
-- Reverses only what 003 added. tenants/users/api_keys are owned by
-- 0001_init.sql and are intentionally left in place.

DROP TABLE IF EXISTS usage_counters;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS scan_jobs;
DROP TABLE IF EXISTS verified_domains;

ALTER TABLE api_keys DROP COLUMN IF EXISTS last_used_at;
ALTER TABLE api_keys DROP COLUMN IF EXISTS prefix;

ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_plan_tier_check;
ALTER TABLE tenants DROP COLUMN IF EXISTS status;
ALTER TABLE tenants DROP COLUMN IF EXISTS plan_tier;
