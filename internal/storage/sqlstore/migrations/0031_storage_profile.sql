-- 0031_storage_profile.sql
-- Persisted output of StorageProfiler scans, powering the /usage storage
-- sections. Snapshots are kept (not overwritten) so the page can show a growth
-- curve rather than a single reading — file size is not a usable proxy for data
-- growth while freed pages are never reclaimed.
--
-- Split into run header + per-table rows so one scan is one transaction and a
-- partially-written scan cannot be read as complete.

CREATE TABLE IF NOT EXISTS storage_profile_runs (
  id                TEXT PRIMARY KEY,
  captured_at       TEXT    NOT NULL,
  engine            TEXT    NOT NULL,
  total_bytes       INTEGER NOT NULL,
  reclaimable_bytes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_profile_tables (
  run_id      TEXT    NOT NULL REFERENCES storage_profile_runs(id) ON DELETE CASCADE,
  table_name  TEXT    NOT NULL,
  row_count   INTEGER NOT NULL,
  data_bytes  INTEGER NOT NULL,
  index_bytes INTEGER NOT NULL,
  PRIMARY KEY (run_id, table_name)
);

CREATE INDEX IF NOT EXISTS idx_storage_profile_runs_at
  ON storage_profile_runs(captured_at);
