-- Endpoint Performance: raw per-request transaction events + hourly rollup.
-- Raw rows are pruned at TransactionsRawDays (default 2). The pruner rolls up
-- closed hours into transaction_rollup_hourly (idempotent UPSERT) BEFORE
-- deleting raw rows. The Endpoints page reads current 24h from raw and prev
-- 24h-vs-7d-ago from the rollup table.

CREATE TABLE transaction_events (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    method      TEXT NOT NULL DEFAULT '',
    status_code INTEGER,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    ts          TEXT NOT NULL
);
CREATE INDEX idx_tx_events_route  ON transaction_events(org_id, project_id, name, ts DESC);
CREATE INDEX idx_tx_events_recent ON transaction_events(org_id, project_id, ts DESC);

CREATE TABLE transaction_rollup_hourly (
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    method      TEXT NOT NULL DEFAULT '',
    hour_bucket TEXT NOT NULL,    -- 'YYYY-MM-DDTHH:00:00Z' (lex-sortable)
    hits        INTEGER NOT NULL,
    sum_ms      INTEGER NOT NULL,
    errors      INTEGER NOT NULL,
    PRIMARY KEY (org_id, project_id, name, method, hour_bucket)
);
CREATE INDEX idx_tx_rollup_recent ON transaction_rollup_hourly(org_id, project_id, hour_bucket DESC);
