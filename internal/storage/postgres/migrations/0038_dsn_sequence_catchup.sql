-- 0038_dsn_sequence_catchup.sql — advance projects_dsn_id_seq past the rows
-- that were created before it was used.
--
-- 0035 created the sequence and made it the column default, but CreateProject
-- always supplied an explicit dsn_id — (SELECT COALESCE(MAX(dsn_id), 0) + 1
-- FROM projects), the SQLite spelling — so the default never fired and the
-- sequence has sat at 1 on every install since.
--
-- That MAX form is a tenant-path read. Under row-level security it sees only
-- the caller's own org, so the second organisation on an install computed the
-- same dsn_id the first one had and collided on idx_projects_dsn_id, which is
-- unique install-wide: no org after the first could create its first project.
-- Dialect.NextProjectDSN now draws from the sequence instead, which belongs to
-- no tenant.
--
-- Which leaves the sequence behind whatever rows already exist. Catch it up, or
-- the first project created after this migration collides on 1.
--
-- Postgres-only: SQLite has no sequence and keeps the MAX form, which is
-- correct there — no policy narrows it, and its pool is capped at one
-- connection so two creates cannot race. parityFloor moves to 39.
SELECT setval('projects_dsn_id_seq',
              GREATEST((SELECT COALESCE(MAX(dsn_id), 0) FROM projects), 1),
              -- is_called = true: the next nextval returns this value + 1, so
              -- an install with projects 1..N resumes at N+1 rather than
              -- handing out N a second time.
              true);
