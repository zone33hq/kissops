-- 0022_alerts_collab.sql
-- Alerts collaboration & tier-gated visibility:
--   * assigned_to + incident_link on alerts
--   * alert_timeline: unified table for system state-changes + user comments.
--     Always recorded; the saas_starter UI filters down to fired/acked/resolved.
--     saas_pro sees the full audit trail. Detail-page access itself is never
--     age-gated — only the list view applies the 7-day starter filter.
--   * Backfill: a row per existing alert so detail pages never render blank.

ALTER TABLE alerts ADD COLUMN assigned_to   TEXT;
ALTER TABLE alerts ADD COLUMN incident_link TEXT;

CREATE TABLE alert_timeline (
    id             TEXT PRIMARY KEY,
    alert_id       TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    org_id         TEXT NOT NULL,
    kind           TEXT NOT NULL,   -- 'fired'|'acked'|'resolved'|'assigned'|'unassigned'|'commented'|'link_set'|'link_cleared'
    actor_user_id  TEXT,            -- null for system events ('fired'); set for user actions
    target_user_id TEXT,            -- null except for 'assigned'/'unassigned'
    body           TEXT NOT NULL DEFAULT '', -- free-text comment; '' for non-comment kinds
    created_at     TEXT NOT NULL
);
CREATE INDEX idx_alert_timeline_alert  ON alert_timeline(alert_id, created_at);
CREATE INDEX idx_alert_timeline_target ON alert_timeline(target_user_id, created_at);

-- Backfill: never show a blank timeline for pre-feature alerts.
-- 'fired' from opened_at, 'acked' from acked_at/acked_by, 'resolved' from resolved_at.
INSERT INTO alert_timeline (id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at)
SELECT lower(hex(randomblob(16))), id, org_id, 'fired', NULL, NULL, '', opened_at
FROM alerts;

INSERT INTO alert_timeline (id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at)
SELECT lower(hex(randomblob(16))), id, org_id, 'acked', acked_by, NULL, '', acked_at
FROM alerts WHERE acked_at IS NOT NULL;

INSERT INTO alert_timeline (id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at)
SELECT lower(hex(randomblob(16))), id, org_id, 'resolved', NULL, NULL, COALESCE(resolved_reason,''), resolved_at
FROM alerts WHERE resolved_at IS NOT NULL;
