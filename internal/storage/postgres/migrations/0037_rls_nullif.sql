-- 0037_rls_nullif.sql — close the empty-string hole in the tenant policies,
-- and the schema-blind check that could mint a partition without one.
--
-- 0036 wrote every policy as `org_id = current_setting('app.org_id', true)` and
-- its header claimed an unset scope yields NULL, hence no rows. The driver does
-- not leave it unset. rlsConn.scope sets app.org_id to the EMPTY STRING when no
-- tenant is bound, and '' is a value, not an absence.
--
-- That matters because '' is a real org_id in this schema:
-- route_timings_hourly records anonymous requests under it (RouteTimer.Observe
-- is called with an empty org, and UpsertRouteTimings says so). So an unscoped
-- tenant-path session could read that bucket, and WITH CHECK let it INSERT
-- '' rows into any tenant table at all. Fail-closed was not holding.
--
-- The fix is nullif, which maps '' back to NULL and restores "no scope matches
-- nothing".
--
-- Postgres-only, like 0036 — SQLite has no RLS, so there is nothing to mirror.
-- parityFloor in migration_parity_test.go moves to 38 accordingly.

-- One definition of the predicate, because five copies of it are what caused
-- this. Every policy below calls it, and so does kissops_secure_partition, so a
-- future change to what "the current tenant" means has exactly one site.
--
-- STABLE rather than IMMUTABLE: it reads a session setting, so it is constant
-- within a statement but not across them. A STABLE SQL function of this shape
-- is inlined by the planner, so the policies cost what the inline expression
-- cost.
CREATE OR REPLACE FUNCTION kissops_current_org() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT nullif(current_setting('app.org_id', true), '')
$$;

-- kissops_secure_partition, with two changes from the 0035 original.
--
-- First, the new predicate, so partitions minted from here on do not carry the
-- empty-string hole. Without this the loop below would fix every partition that
-- exists today and the maintainer would go on creating vulnerable ones every
-- hour — the failure mode that makes a migration look like it worked.
--
-- Second, and separately: the "does this policy already exist" guard matched on
-- relname alone, with no schema qualification. pg_class holds every schema's
-- tables, so once ANY schema had a partition of a given name with a
-- tenant_isolation policy, this function silently skipped creating one for the
-- same-named partition in every other schema — leaving it with RLS forced on
-- and no policy at all, which denies the app role and, worse, reads as secured
-- to anything that only checks relrowsecurity. A single-schema install never
-- sees it; anything running more than one schema against a database does.
CREATE OR REPLACE FUNCTION kissops_secure_partition(part text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', part);
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy p
          JOIN pg_class c ON c.oid = p.polrelid
         WHERE c.relname = part
           AND c.relnamespace = current_schema()::regnamespace
           AND p.polname = 'tenant_isolation'
    ) THEN
        EXECUTE format($p$
            CREATE POLICY tenant_isolation ON %I
                USING      (org_id = kissops_current_org())
                WITH CHECK (org_id = kissops_current_org())
        $p$, part);
    END IF;
END $$;

-- Every tenant_isolation policy that exists, on parents AND on partitions.
--
-- Driven off pg_policy rather than a hard-coded table list: the day partitions
-- carry their own copies of this policy, there are already several hundred of
-- them, and more arrive every hour. Enumerating the catalog is the only version
-- of this that cannot miss one.
--
-- The list is materialised into an array before any DDL runs. Looping directly
-- over the catalog query while dropping and creating the very rows it scans is
-- how you get partitions visited twice or not at all.
--
-- orgs is excluded because its predicate is on id, not org_id; it is handled
-- below.
DO $$
DECLARE
    names text[];
    t text;
BEGIN
    SELECT array_agg(c.relname ORDER BY c.relname) INTO names
      FROM pg_policy p
      JOIN pg_class c ON c.oid = p.polrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = current_schema()
       AND p.polname = 'tenant_isolation'
       AND c.relname <> 'orgs';

    IF names IS NULL THEN
        RETURN;
    END IF;

    FOREACH t IN ARRAY names LOOP
        EXECUTE format('DROP POLICY tenant_isolation ON %I', t);
        EXECUTE format($p$
            CREATE POLICY tenant_isolation ON %I
                USING      (org_id = kissops_current_org())
                WITH CHECK (org_id = kissops_current_org())
        $p$, t);
    END LOOP;
END $$;

-- Backfill: any partition the schema-blind guard above skipped has no policy at
-- all, so the loop just now did not see it. Every leaf of a partitioned tenant
-- table that is still policy-less gets one here, through the repaired function.
DO $$
DECLARE
    names text[];
    t text;
BEGIN
    SELECT array_agg(c.relname ORDER BY c.relname) INTO names
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_inherits i ON i.inhrelid = c.oid
     WHERE n.nspname = current_schema()
       AND c.relkind = 'r'
       AND EXISTS (
           SELECT 1 FROM pg_attribute a
            WHERE a.attrelid = c.oid AND a.attname = 'org_id' AND a.attnum > 0
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_policy p
            WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation'
       );

    IF names IS NULL THEN
        RETURN;
    END IF;

    FOREACH t IN ARRAY names LOOP
        PERFORM kissops_secure_partition(t);
    END LOOP;
END $$;

-- orgs is the tenant itself, so its own id is the predicate.
DROP POLICY IF EXISTS tenant_isolation ON orgs;
CREATE POLICY tenant_isolation ON orgs
    USING      (id = kissops_current_org())
    WITH CHECK (id = kissops_current_org());

-- users is reachable only through memberships, which is itself tenant-scoped.
DROP POLICY IF EXISTS tenant_members ON users;
CREATE POLICY tenant_members ON users
    FOR SELECT
    USING (EXISTS (
        SELECT 1 FROM memberships m
         WHERE m.user_id = users.id
           AND m.org_id = kissops_current_org()
    ));
