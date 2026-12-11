-- 0006_retention_categories.sql
-- Add per-category log retention columns to retention_policies.

ALTER TABLE retention_policies ADD COLUMN app_log_days    INTEGER NOT NULL DEFAULT 7;
ALTER TABLE retention_policies ADD COLUMN access_log_days INTEGER NOT NULL DEFAULT 3;
ALTER TABLE retention_policies ADD COLUMN audit_log_days  INTEGER NOT NULL DEFAULT 30;
