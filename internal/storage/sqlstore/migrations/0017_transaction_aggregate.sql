-- transaction_events rows can now represent either a single request (legacy:
-- hits=1, duration_ms = the request's duration) or an aggregated time window
-- written by the in-process TransactionAggregator (hits=N, duration_ms = sum
-- of all N durations). The avg-per-request is always
-- CAST(SUM(duration_ms) AS REAL) / NULLIF(SUM(hits), 0).
--
-- See internal/metrics/aggregator.go.

ALTER TABLE transaction_events ADD COLUMN hits   INTEGER NOT NULL DEFAULT 1;
ALTER TABLE transaction_events ADD COLUMN errors INTEGER NOT NULL DEFAULT 0;

-- Backfill so historical rows return the right SUM(errors) under the new query.
-- duration_ms keeps its old meaning for hits=1 rows (= one request's duration,
-- which == the row's window-sum because N=1), so no backfill needed there.
UPDATE transaction_events SET errors = 1 WHERE status_code IS NOT NULL AND status_code >= 400;
