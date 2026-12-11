-- 0005_logs_pings.sql

CREATE TABLE logs (
    org_id     TEXT NOT NULL,
    project_id TEXT NOT NULL,
    category   TEXT NOT NULL DEFAULT 'app',  -- app | access | audit
    ts         TEXT NOT NULL,                -- ISO8601 UTC
    level      TEXT NOT NULL DEFAULT 'info', -- debug|info|warning|error|critical
    source     TEXT,
    raw        BLOB NOT NULL                 -- full original text or JSON blob (<=16KB)
);
CREATE INDEX idx_logs_recent          ON logs(org_id, project_id, category, ts DESC);
CREATE INDEX idx_logs_recent_any_cat  ON logs(org_id, project_id, ts DESC);
CREATE INDEX idx_logs_source_ts       ON logs(org_id, project_id, source, ts);

ALTER TABLE projects ADD COLUMN access_drop_static INTEGER NOT NULL DEFAULT 1;

CREATE TABLE ping_monitors (
    id                     TEXT PRIMARY KEY,
    org_id                 TEXT NOT NULL,
    project_id             TEXT NOT NULL,
    name                   TEXT NOT NULL,
    kind                   TEXT NOT NULL DEFAULT 'cron',  -- cron | uptime
    token                  TEXT NOT NULL UNIQUE,
    expected_every_seconds INTEGER NOT NULL DEFAULT 60,
    grace_window_seconds   INTEGER NOT NULL DEFAULT 30,
    url                    TEXT,
    created_at             TEXT NOT NULL
);
CREATE INDEX idx_ping_monitors_project ON ping_monitors(org_id, project_id);
CREATE INDEX idx_ping_monitors_token   ON ping_monitors(token);

CREATE TABLE ping_events (
    org_id      TEXT NOT NULL,
    monitor_id  TEXT NOT NULL,
    ts          TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'ok',  -- ok | fail | start
    duration_ms INTEGER NOT NULL DEFAULT 0,
    source_ip   TEXT
);
CREATE INDEX idx_ping_events_monitor ON ping_events(monitor_id, ts DESC);
