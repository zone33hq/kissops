-- 0008_alerts.sql
-- Alert Router Phase A: alerts + notification_channels + routing_keys + escalation_policies.

CREATE TABLE alerts (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL,
    project_id      TEXT,                              -- nullable: cross-project alerts allowed
    source          TEXT NOT NULL,                     -- 'ingest' | 'trigger'
    trigger_kind    TEXT,                              -- 'cron_missed' | 'error_spike' | 'uptime_down' | NULL when source='ingest'
    severity        TEXT NOT NULL DEFAULT 'error',     -- info | warning | error | critical
    title           TEXT NOT NULL,
    summary         TEXT,
    dedup_key       TEXT NOT NULL,
    payload_json    BLOB,                              -- raw inbound JSON or trigger-built struct
    status          TEXT NOT NULL DEFAULT 'open',      -- open | acked | resolved
    fired_count     INTEGER NOT NULL DEFAULT 1,
    opened_at       TEXT NOT NULL,
    last_fired_at   TEXT NOT NULL,
    acked_at        TEXT,
    acked_by        TEXT,
    resolved_at     TEXT,
    last_notified_at TEXT,
    resolved_reason TEXT                                -- 'manual' | 'cleared' | 'stale' | 'external'
);
CREATE INDEX idx_alerts_org_status     ON alerts(org_id, status, last_fired_at DESC);
-- Partial unique: only one OPEN/ACKED alert per (org, dedup_key) at a time.
-- "Released on resolve" semantics: status='resolved' rows are excluded from the constraint.
CREATE UNIQUE INDEX idx_alerts_dedup_open ON alerts(org_id, dedup_key) WHERE status != 'resolved';

CREATE TABLE notification_channels (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,                          -- 'email' | 'webhook' | 'slack'
    config_json BLOB NOT NULL,                          -- {"to_address":"..."} or {"url":"..."}
    created_at  TEXT NOT NULL,
    disabled_at TEXT
);
CREATE INDEX idx_channels_org ON notification_channels(org_id);

CREATE TABLE routing_keys (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    token       TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);
CREATE INDEX idx_routing_keys_token   ON routing_keys(token);
CREATE INDEX idx_routing_keys_project ON routing_keys(org_id, project_id);

CREATE TABLE escalation_policies (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL,
    name            TEXT NOT NULL,
    is_default      INTEGER NOT NULL DEFAULT 0,
    -- Phase A: one stage, all-channels-fan-out. The channel_ids JSON encodes the stage.
    channel_ids_json BLOB NOT NULL,                     -- ["chan_1","chan_2",...] — order ignored in Phase A
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_policies_org ON escalation_policies(org_id, is_default DESC);
