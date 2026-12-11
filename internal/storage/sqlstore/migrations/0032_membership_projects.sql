-- 0032_membership_projects.sql
-- Per-project member scope.
--
-- The rule is deliberately one sentence: a member with NO rows here sees every
-- project in the org; a member WITH rows sees exactly those. That keeps a
-- single concept ("this member is limited to these projects") instead of a
-- second role dimension, and it makes the migration a no-op for every existing
-- install — nobody has rows, so nobody's access changes.
--
-- Owners and admins are never scoped; the store rejects writes for them rather
-- than relying on the UI, because scoping an owner locks them out of the org
-- settings they are responsible for.

CREATE TABLE membership_projects (
    org_id     TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    PRIMARY KEY (org_id, user_id, project_id),
    FOREIGN KEY (org_id, user_id) REFERENCES memberships(org_id, user_id) ON DELETE CASCADE
);

CREATE INDEX idx_membership_projects_member ON membership_projects(org_id, user_id);
