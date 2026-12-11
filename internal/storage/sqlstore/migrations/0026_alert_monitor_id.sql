-- 0026_alert_monitor_id.sql
-- Add a nullable monitor_id link on alerts so the Monitors page can render
-- an "alert open" pill on rows that currently have an unresolved alert.
-- Populated only by monitor-source triggers (uptime_down / cron_missed);
-- left NULL for ingest-source and other trigger kinds.
--
-- The partial index supports the only access pattern this column adds:
-- "for this list of monitor IDs, give me the most recent open alert per
-- monitor." We don't backfill historical rows — open alerts are short-
-- lived and the pill is best-effort UI, not a system-of-record join.

ALTER TABLE alerts ADD COLUMN monitor_id TEXT;

CREATE INDEX IF NOT EXISTS idx_alerts_open_by_monitor
  ON alerts(monitor_id, status)
  WHERE monitor_id IS NOT NULL;
