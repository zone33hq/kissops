-- 0042_log_archive.sql — immutable log archive: destinations, manifest, lease.
--
-- A destination row is keyed by (org, project); project '' is the org default
-- and a project row overrides it, so an agency can send one client's logs to
-- that client's bucket later without a migration. The secret is sealed with
-- AES-256-GCM under ARCHIVE_SECRET_KEY; there is no plaintext column.
--
-- One manifest row per uploaded object: what was written, its SHA-256, and
-- prev_sha256, the hash of the previous object in the same (org, project,
-- category) chain. Rows are never updated or deleted by the application.
--
-- The lease table is instance-wide, not tenant data: one row per worker
-- name, held by whichever instance renewed it last.

CREATE TABLE archive_destinations (
    org_id               TEXT NOT NULL,
    project_id           TEXT NOT NULL DEFAULT '',
    provider             TEXT NOT NULL DEFAULT 'other',
    endpoint             TEXT NOT NULL DEFAULT '',
    region               TEXT NOT NULL DEFAULT '',
    bucket               TEXT NOT NULL,
    prefix               TEXT NOT NULL DEFAULT '',
    categories           TEXT NOT NULL DEFAULT 'access',
    access_key           TEXT NOT NULL,
    secret_key_enc       BLOB NOT NULL,
    path_style           INTEGER NOT NULL DEFAULT 0,
    sse                  TEXT NOT NULL DEFAULT '',
    enabled              INTEGER NOT NULL DEFAULT 1,
    last_test_at         TEXT,
    last_test_error      TEXT NOT NULL DEFAULT '',
    last_verify_at       TEXT,
    verify_json          TEXT NOT NULL DEFAULT '',
    last_success_at      TEXT,
    last_error           TEXT NOT NULL DEFAULT '',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id)
);

CREATE TABLE log_archive_objects (
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    category    TEXT NOT NULL,
    day         TEXT NOT NULL,
    hour        INTEGER NOT NULL,
    bucket      TEXT NOT NULL,
    object_key  TEXT NOT NULL,
    format      TEXT NOT NULL DEFAULT 'jsonl.gz',
    row_count   INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    sha256      TEXT NOT NULL,
    prev_sha256 TEXT NOT NULL DEFAULT '',
    min_ts      TEXT NOT NULL,
    max_ts      TEXT NOT NULL,
    written_at  TEXT NOT NULL,
    PRIMARY KEY (org_id, project_id, category, day, hour)
);
CREATE INDEX idx_archive_objects_window
    ON log_archive_objects (org_id, project_id, category, min_ts, max_ts);

CREATE TABLE archive_lease (
    name       TEXT PRIMARY KEY,
    holder     TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
