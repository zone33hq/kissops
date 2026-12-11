-- 0054_ping_events_org_ts.sql — org-leading index for ping_events' prune.
--
-- ping_events is the one pruned table with no org_id-leading index: its only
-- index is (monitor_id, ts DESC), from before org-wide retention existed. The
-- prune job's WHERE is org-wide (`org_id = ? AND ts < ?`, see
-- pruneJobs in internal/storage/sqlstore/prune.go — ping_events has no
-- project_id column, so it can't be chunked per project like the other event
-- tables), so without this index every chunk SCANs the whole table.
CREATE INDEX idx_ping_events_org_ts ON ping_events(org_id, ts);
