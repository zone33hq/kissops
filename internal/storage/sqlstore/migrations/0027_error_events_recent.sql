-- 0027_error_events_recent.sql
-- The release strip on /endpoints and /warroom asks "which releases were seen
-- for this project since T". That filters (org_id, project_id, ts) with no
-- group_key, so idx_error_events_group can only use its first two columns and
-- SQLite walks every error row in the project, then hits the table for the
-- release value. Measured on the test VM: 76ms over 6.2k rows, and error
-- volume there is ~11.4k rows/day against a 14-day retention.
--
-- `release` is carried in the index so the query is covering — it never
-- touches the (BLOB-heavy) table at all.

CREATE INDEX IF NOT EXISTS idx_error_events_recent
  ON error_events(org_id, project_id, ts DESC, release);
