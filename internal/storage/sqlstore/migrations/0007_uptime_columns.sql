-- 0007_uptime_columns.sql
-- Configurable HTTP probe semantics for kind='uptime' monitors.

ALTER TABLE ping_monitors ADD COLUMN expected_status  INTEGER NOT NULL DEFAULT 200;
ALTER TABLE ping_monitors ADD COLUMN timeout_seconds  INTEGER NOT NULL DEFAULT 10;
ALTER TABLE ping_monitors ADD COLUMN method           TEXT    NOT NULL DEFAULT 'GET';
