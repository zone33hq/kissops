-- 0043_alerts_dedup_per_project.sql — one open alert per (org, project, dedup_key).
--
-- idx_alerts_dedup_open allowed one open or acked alert per (org_id, dedup_key),
-- and the store matched dedup keys on the org alone. Any project's credential
-- on POST /v1/alerts — its DSN's ingest token or a routing key — could resolve
-- another project's open alert by its dedup_key, or open the key first so the
-- other project's real alert only bumped a row routed to the wrong policy.
-- OpenAlert, LookupOpenAlertByDedup and ResolveAlertByDedupKey now match
-- (org_id, project_id, dedup_key); this index is what lets two projects hold an
-- open alert of the same key at once.
--
-- project_id is nullable: an alert may have no project. A unique index treats
-- NULLs as distinct, so an index on project_id itself would stop project-less
-- alerts deduplicating at all. The index is on COALESCE(project_id, ''), and
-- the store matches with the same expression: an alert with no project dedups
-- against project-less alerts only.
--
-- No backfill, no data change. The new index is strictly less restrictive than
-- the old one — the same partial predicate, one more column in the key — so no
-- existing row can violate it. It is created before the old index is dropped,
-- in the migration's transaction. An index is not a table: grants and
-- row-level security on alerts are untouched.
--
-- Shared schema, byte-for-byte the same in both engines. TestMigrationParity
-- requires the same version and the same name in both directories. Numbered
-- 0043 because main already has 0042; the runner is membership-based, so the
-- gap is harmless.

CREATE UNIQUE INDEX idx_alerts_dedup_open_project
    ON alerts(org_id, (COALESCE(project_id, '')), dedup_key)
    WHERE status != 'resolved';

DROP INDEX IF EXISTS idx_alerts_dedup_open;
