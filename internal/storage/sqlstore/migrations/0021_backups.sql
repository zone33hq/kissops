-- Backup reports: append-only, hash-chained for tamper evidence.
-- row_hash = sha256(prev_hash || ":" || ts || ":" || size_bytes || ":" || body)
-- prev_hash = empty string for the first row in each (org, project, source) chain.
CREATE TABLE backup_reports (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id      TEXT    NOT NULL,
  project_id  TEXT    NOT NULL,
  source      TEXT    NOT NULL,        -- caller tag: postgres-nightly, s3-list, …
  format      TEXT    NOT NULL,        -- 'text' | 'json'
  body        TEXT    NOT NULL,        -- raw text or pretty-formatted JSON
  size_bytes  INTEGER,                 -- optional total backup payload size
  ts          TEXT    NOT NULL,        -- server-side timestamp (UTC)
  prev_hash   TEXT    NOT NULL,
  row_hash    TEXT    NOT NULL
);

CREATE INDEX idx_backup_reports_project_ts
  ON backup_reports(org_id, project_id, ts DESC);
CREATE INDEX idx_backup_reports_source_ts
  ON backup_reports(org_id, project_id, source, ts DESC);

-- Backup inventory snapshot: per-source list of backup artifacts. Replaced
-- on each ingest for (org, project, source). Used to compute retention,
-- total size and oldest-newest spread.
CREATE TABLE backup_inventory (
  org_id       TEXT    NOT NULL,
  project_id   TEXT    NOT NULL,
  source       TEXT    NOT NULL,
  name         TEXT    NOT NULL,
  size_bytes   INTEGER NOT NULL,
  modified_ts  TEXT    NOT NULL,
  ingested_ts  TEXT    NOT NULL,
  PRIMARY KEY (org_id, project_id, source, name)
);

CREATE INDEX idx_backup_inventory_modified
  ON backup_inventory(org_id, project_id, source, modified_ts DESC);

-- Backup schedules: user-declared expected cadence. The watcher emits a
-- 'backup-late:<proj>:<source>' alert when max(ts) is older than now -
-- (expected_every + grace_window).
CREATE TABLE backup_schedules (
  org_id         TEXT    NOT NULL,
  project_id     TEXT    NOT NULL,
  source         TEXT    NOT NULL,
  expected_every INTEGER NOT NULL,    -- seconds
  grace_window   INTEGER NOT NULL,    -- seconds
  PRIMARY KEY (org_id, project_id, source)
);
