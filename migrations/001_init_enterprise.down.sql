-- 001_init_enterprise.down.sql
-- Explicit rollback of 001_init_enterprise.up.sql (never run automatically).

DROP TABLE IF EXISTS translog_heads;
DROP TABLE IF EXISTS translog_logs;
DROP TABLE IF EXISTS translog_leaves;
DROP TABLE IF EXISTS authz_audit;
DROP TABLE IF EXISTS reports;
DROP TABLE IF EXISTS audit_jobs;
