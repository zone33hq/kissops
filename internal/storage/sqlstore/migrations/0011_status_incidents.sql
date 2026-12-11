-- 0010_status_incidents.sql
-- Manual incidents and scheduled maintenance attached to status pages.
-- Incidents and maintenances share one table; kind disambiguates.

CREATE TABLE status_incidents (
    id                  TEXT PRIMARY KEY,
    status_page_id      TEXT NOT NULL REFERENCES status_pages(id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'incident',  -- 'incident' | 'maintenance'
    status              TEXT NOT NULL,                     -- incident: investigating|identified|monitoring|resolved
                                                           -- maintenance: scheduled|in_progress|completed
    impact              TEXT NOT NULL DEFAULT 'minor',     -- none | minor | major | critical
    started_at          TEXT NOT NULL,
    scheduled_for       TEXT,                              -- maintenance only
    scheduled_until     TEXT,                              -- maintenance only
    resolved_at         TEXT,
    created_by          TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at          TEXT NOT NULL
);

-- Index optimised for "list active first, then recent" queries on the public page.
CREATE INDEX idx_status_incidents_page_active
    ON status_incidents(status_page_id, resolved_at, started_at DESC);

CREATE TABLE status_incident_updates (
    id              TEXT PRIMARY KEY,
    incident_id     TEXT NOT NULL REFERENCES status_incidents(id) ON DELETE CASCADE,
    ts              TEXT NOT NULL,
    status          TEXT NOT NULL,
    body            TEXT NOT NULL,
    posted_by       TEXT REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX idx_status_incident_updates_incident
    ON status_incident_updates(incident_id, ts DESC);

CREATE TABLE status_incident_components (
    incident_id     TEXT NOT NULL REFERENCES status_incidents(id) ON DELETE CASCADE,
    component_id    TEXT NOT NULL REFERENCES status_components(id) ON DELETE CASCADE,
    impact          TEXT NOT NULL DEFAULT 'minor',
    PRIMARY KEY (incident_id, component_id)
);
