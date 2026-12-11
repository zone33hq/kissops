-- 0040_pgonly_rls_partitioned_parents.sql — the middle of a two-level tree.
--
-- logs is partitioned twice: by category into logs_app / logs_access /
-- logs_audit / logs_other, and each of those by day. Row-level security reached
-- the top and the bottom and missed the middle:
--
--   logs                      0036 + 0037            ✓
--   └─ logs_app               nothing                ✗
--      └─ logs_app_20260910   secure_partition()     ✓
--
-- Postgres applies the policies of the table NAMED in the query. A query
-- against logs is filtered by the parent's policy; a query against logs_app is
-- filtered by nothing. GRANT ... ON ALL TABLES IN SCHEMA covers partitioned
-- tables too, so kissops_app — the role that exists precisely because it cannot
-- bypass isolation — could read every tenant's logs in one statement.
--
-- Measured, not assumed:
--
--     as kissops_app, app.org_id = 'org-alpha'
--     SELECT ... FROM logs      -> 1 row  (org-alpha)
--     SELECT ... FROM logs_app  -> 2 rows (org-alpha, org-bravo)
--
-- Never reachable over HTTP: every handler queries the parent. What was missing
-- was the backstop the whole design exists to provide — "a query that forgets
-- its tenant filter returns nothing rather than someone else's rows".
--
-- Why three passes missed it, which is the part worth remembering:
--
--   * 0036 enabled RLS from a hardcoded list naming logs, not its children.
--   * 0037's rewrite loop only touched policies that already existed, and these
--     four had none.
--   * 0037's backfill filtered on relkind = 'r'. An intermediate partition is
--     'p'.
--
-- One blind spot, three times. The conformance tests now assert over
-- relkind IN ('r','p') so the fourth time fails the build instead.
--
-- Postgres-only. Named *_pgonly_* rather than moving parityFloor a third time —
-- the marker states intent per file, which is what migration_parity_test.go
-- asked for.

DO $$
DECLARE
    names text[];
    t text;
BEGIN
    -- 0037's backfill without the relkind restriction: anything carrying an
    -- org_id column and no tenant_isolation policy, partitioned or not.
    SELECT array_agg(c.relname ORDER BY c.relname) INTO names
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = current_schema()
       AND c.relkind IN ('r', 'p')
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

    -- Through the shared helper, so the predicate keeps exactly one definition
    -- site. ALTER TABLE ... ENABLE ROW LEVEL SECURITY applies to partitioned
    -- tables as readily as to ordinary ones.
    FOREACH t IN ARRAY names LOOP
        PERFORM kissops_secure_partition(t);
    END LOOP;
END $$;
