-- 0039_status_page_public_token.sql — capability URLs for public status pages.
--
-- The public URL was /status/{slug}, and uniqueSlug defaulted the slug to the
-- project's own — "web", "api", "shop". Every status page on an install was
-- therefore reachable by guessing short common words, which is not what anyone
-- means by a page you share with customers during an incident.
--
-- public_token is the authorisation now: 20 bytes of crypto/rand as 40
-- lowercase hex characters, minted in Go. The URL becomes
-- /status/{slug}-{token} and the slug half is decoration.
--
-- Which also lets the slug index stop being global. It was unique across the
-- whole install, so uniqueSlug probed it on the privileged pool and one org
-- could test whether another had taken a name. Per-org uniqueness ends that.
--
-- Shared schema, so this file exists byte-for-byte in both engines except for
-- the backfill expression, which has no portable spelling. TestMigrationParity
-- requires the same version and the same name in both directories.

ALTER TABLE status_pages ADD COLUMN public_token TEXT NOT NULL DEFAULT '';

-- Existing rows need a value before the unique index goes on. gen_random_uuid()
-- is built into Postgres 13+ and draws from a strong source, so this needs no
-- pgcrypto; it is volatile, so each page gets its own. Two of them trimmed to
-- 40 hex characters matches the SQLite spelling and the Go minting path. Every
-- token minted after this migration comes from crypto/rand in Go; this
-- expression exists only to give the rows that already exist something
-- distinct.
UPDATE status_pages
   SET public_token = replace(gen_random_uuid()::text, '-', '')
                      || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)
 WHERE public_token = '';

CREATE UNIQUE INDEX idx_status_pages_public_token ON status_pages(public_token);

-- Slug uniqueness drops from install-wide to per-org.
DROP INDEX IF EXISTS idx_status_pages_slug;
CREATE UNIQUE INDEX idx_status_pages_org_slug ON status_pages(org_id, slug);
