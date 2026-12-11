-- 0009_status_pages.sql
-- Public status pages (one per project). Components display the live state of
-- linked uptime/cron monitors, with manual override always winning.

CREATE TABLE status_pages (
    id                          TEXT PRIMARY KEY,
    org_id                      TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id                  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    slug                        TEXT NOT NULL,                          -- globally unique (see index below)
    name                        TEXT NOT NULL,
    description                 TEXT NOT NULL DEFAULT '',
    public_enabled              INTEGER NOT NULL DEFAULT 0,             -- 0 = draft, 1 = served publicly
    brand_logo_url              TEXT NOT NULL DEFAULT '',
    brand_color                 TEXT NOT NULL DEFAULT '',
    custom_domain               TEXT NOT NULL DEFAULT '',               -- Cut C
    custom_domain_verified_at   TEXT,                                   -- Cut C
    created_at                  TEXT NOT NULL,
    updated_at                  TEXT NOT NULL
);

-- One status page per project.
CREATE UNIQUE INDEX idx_status_pages_project ON status_pages(project_id);

-- Slug uniqueness across the install (the public URL is /status/{slug}).
CREATE UNIQUE INDEX idx_status_pages_slug ON status_pages(slug);

-- Custom domains must also be globally unique when set; empty strings are ignored.
CREATE UNIQUE INDEX idx_status_pages_custom_domain
    ON status_pages(custom_domain) WHERE custom_domain != '';

CREATE TABLE status_components (
    id                      TEXT PRIMARY KEY,
    status_page_id          TEXT NOT NULL REFERENCES status_pages(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    description             TEXT NOT NULL DEFAULT '',
    position                INTEGER NOT NULL DEFAULT 0,
    monitor_id              TEXT REFERENCES ping_monitors(id) ON DELETE SET NULL,
    status_mode             TEXT NOT NULL DEFAULT 'auto',              -- 'auto' | 'manual'
    current_status          TEXT NOT NULL DEFAULT 'operational',       -- operational | degraded | partial_outage | major_outage | under_maintenance
    current_status_source   TEXT NOT NULL DEFAULT 'auto',              -- 'auto' or a user_id when manually set
    current_status_set_at   TEXT NOT NULL,
    created_at              TEXT NOT NULL
);

CREATE INDEX idx_status_components_page ON status_components(status_page_id, position);
CREATE INDEX idx_status_components_monitor ON status_components(monitor_id) WHERE monitor_id IS NOT NULL;
