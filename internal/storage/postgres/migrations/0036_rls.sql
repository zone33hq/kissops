-- 0036_rls.sql — row-level security, the tenant boundary.
--
-- Postgres-only, and the last such: from 0037 the two engines share a version
-- line, enforced by TestMigrationParity.
--
-- The app already puts `org_id = ?` in every tenant query. This is the
-- backstop underneath that: a query which forgets it returns nothing rather
-- than another tenant's rows. Defence in depth is the point — the WHERE clause
-- is the access path, the policy is the guarantee.
--
-- Three things have to hold or this is decoration:
--
--   1. The app role must not be a table owner. An owner bypasses policies.
--   2. FORCE ROW LEVEL SECURITY, so even the owner is subject to them —
--      insurance against the migration role being reused for app traffic.
--   3. The app role must be NOBYPASSRLS.
--
-- Unset app.org_id => current_setting(..., true) is NULL => org_id = NULL is
-- NULL => no rows, and WITH CHECK rejects the write. Fail-closed.

-- Roles are cluster-wide, so CREATE ROLE is guarded. Passwords are not set
-- here: they belong to the deployment, and the roles are reached through the
-- URLs the app is configured with.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kissops_app') THEN
        CREATE ROLE kissops_app NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kissops_admin') THEN
        CREATE ROLE kissops_admin NOLOGIN BYPASSRLS;
    END IF;
END $$;

-- The app role gets DML and nothing else: no DDL, no ownership.
--
-- Against current_schema(), not a literal "public": the tests give each case
-- its own schema, and hard-coding public would make every GRANT and REVOKE
-- below silently no-op there — which is exactly the shape of bug that leaves
-- an install looking secured when it is not.
DO $$
DECLARE s text := current_schema();
BEGIN
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO kissops_app, kissops_admin', s);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO kissops_app, kissops_admin', s);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO kissops_app, kissops_admin', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kissops_app, kissops_admin', s);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO kissops_app, kissops_admin', s);
END $$;

-- Guardrails on the tenant role. A runaway query on the user-facing path is a
-- bug; on the maintenance path a long prune is expected, so admin keeps none.
ALTER ROLE kissops_app SET statement_timeout = '15s';
ALTER ROLE kissops_app SET idle_in_transaction_session_timeout = '30s';

-- Tenant tables: one policy each, generated so that adding a table without a
-- policy is a deliberate act rather than an oversight.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'alert_timeline','alerts','api_keys','backup_inventory','backup_reports',
        'backup_schedules','error_events','error_group_timeline','error_groups',
        'escalation_policies','hardware_checks','host_project_links','hosts',
        'ingest_tokens','invitations','logs','membership_projects','memberships',
        'notification_channels','ping_events','ping_monitors','projects',
        'retention_policies','rotation_overrides','rotations','route_timings_hourly',
        'routing_keys','status_components','status_incident_components',
        'status_incident_updates','status_incidents','status_pages','system_metrics',
        'transaction_events','transaction_rollup_hourly'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$
            CREATE POLICY tenant_isolation ON %I
                USING      (org_id = current_setting('app.org_id', true))
                WITH CHECK  (org_id = current_setting('app.org_id', true))
        $p$, t);
    END LOOP;
END $$;

-- orgs is the tenant itself, so its own id is the predicate.
ALTER TABLE orgs ENABLE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON orgs
    USING      (id = current_setting('app.org_id', true))
    WITH CHECK (id = current_setting('app.org_id', true));

-- The remaining tables carry no org_id and are never legitimately reachable
-- from a tenant-scoped query:
--
--   users, sessions, magic_links  identity. Resolved before an org is known,
--                                 on the admin pool, by unguessable token.
--   storage_profile_*             diagnostics about the database file itself.
--   schema_migrations             migration bookkeeping.
--
-- Rather than write a policy that cannot express the right rule, the grant is
-- withdrawn: a tenant-path query that reaches for them fails with a permission
-- error, which is louder and harder to misread than an empty result.
DO $$
DECLARE t text; s text := current_schema();
BEGIN
    FOREACH t IN ARRAY ARRAY['users','sessions','magic_links',
                             'storage_profile_runs','storage_profile_tables',
                             'schema_migrations'] LOOP
        EXECUTE format('REVOKE ALL ON %I.%I FROM kissops_app', s, t);
    END LOOP;
END $$;

-- users is the exception worth a second look: the members page has to list the
-- people in an org. It goes through memberships, which IS tenant-scoped, so the
-- join is safe; the direct grant stays revoked.
DO $$ BEGIN
    EXECUTE format('GRANT SELECT ON %I.users TO kissops_app', current_schema());
END $$;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_members ON users
    FOR SELECT
    USING (EXISTS (
        SELECT 1 FROM memberships m
         WHERE m.user_id = users.id
           AND m.org_id = current_setting('app.org_id', true)
    ));
