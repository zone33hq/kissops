-- 0035_status_org_id.sql
-- Denormalise org_id onto the status_* child tables.
--
-- These four tables carry tenant data but reach their org only by walking
-- status_page_id -> status_pages.org_id (and, for the two incident children,
-- one or two more hops). That makes every tenant check a join the caller has
-- to remember, and it makes Postgres row-level security impossible: an RLS
-- policy can only read columns on the row it is filtering.
--
-- alert_timeline already carries a denormalised org_id for the same reason.
-- The columns default to '' so the ALTER succeeds on an existing table; the
-- backfill immediately fills them, and every writer stamps them from then on.

ALTER TABLE status_components           ADD COLUMN org_id TEXT NOT NULL DEFAULT '';
ALTER TABLE status_incidents            ADD COLUMN org_id TEXT NOT NULL DEFAULT '';
ALTER TABLE status_incident_updates     ADD COLUMN org_id TEXT NOT NULL DEFAULT '';
ALTER TABLE status_incident_components  ADD COLUMN org_id TEXT NOT NULL DEFAULT '';

UPDATE status_components
   SET org_id = COALESCE((SELECT p.org_id FROM status_pages p
                           WHERE p.id = status_components.status_page_id), '');

UPDATE status_incidents
   SET org_id = COALESCE((SELECT p.org_id FROM status_pages p
                           WHERE p.id = status_incidents.status_page_id), '');

UPDATE status_incident_updates
   SET org_id = COALESCE((SELECT i.org_id FROM status_incidents i
                           WHERE i.id = status_incident_updates.incident_id), '');

UPDATE status_incident_components
   SET org_id = COALESCE((SELECT i.org_id FROM status_incidents i
                           WHERE i.id = status_incident_components.incident_id), '');

-- Org-leading indexes, matching the access pattern every scoped query now uses.
CREATE INDEX idx_status_components_org        ON status_components(org_id, status_page_id, position);
CREATE INDEX idx_status_incidents_org         ON status_incidents(org_id, status_page_id, started_at DESC);
CREATE INDEX idx_status_incident_updates_org  ON status_incident_updates(org_id, incident_id, ts DESC);
