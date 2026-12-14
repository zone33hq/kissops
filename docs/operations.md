# Running KissOPS

Operational detail for a self-hosted install. Start with the
[README](../README.md) quickstart; come here when you run it for real.

- [Configuration](#configuration)
- [Postgres](#postgres)
- [Backups](#backups)
- [Behind your own reverse proxy](#behind-your-own-reverse-proxy)
- [Log archive](#log-archive)
- [No route to the internet](#no-route-to-the-internet)
- [Desktop popups](#desktop-popups)
- [Something is wrong with my install](#something-is-wrong-with-my-install)

## Configuration

Everything is an environment variable. [`.env.example`](../.env.example)
lists them with comments; only `DOMAIN`, `BASE_URL`, `INIT_ADMIN_EMAIL`,
`INIT_ADMIN_PASSWORD` and `COOKIE_SECRET` matter to get started.

- `COOKIE_SECRET` must be at least 32 bytes (`openssl rand -hex 32`); the
  server refuses to start otherwise. Changing it signs everyone out.
- `BASE_URL` must be a bare origin (`https://ops.example.com`, no path); the
  server refuses to start otherwise. It decides the `Secure` flag on cookies,
  HSTS and the links in every email.
- `INIT_ADMIN_EMAIL` and `INIT_ADMIN_PASSWORD` create the first account on
  first boot. Change the password from the UI afterwards.
- Email (invitations, magic links, email notifications) needs `SMTP_*`. SMS
  needs an OVH account (`OVH_*`), voice calls a 46elks account (`ELKS_*`).

## Postgres

The default is SQLite, and it is the right answer for one team: one file, no
database server, nothing to operate.

Postgres covers the two cases SQLite does not: tenant isolation enforced by
the database rather than by the application, or more events than one file
comfortably holds.

```sh
cp .env.example .env   # also set PG_PASSWORD and PG_APP_PASSWORD
docker compose -f docker-compose.pg.yml up -d
```

Same binary, same features, same UI. What changes:

- **Row-level security.** Two roles: the application connects as one that
  cannot bypass RLS and owns no tables, so a query that forgets its tenant
  filter returns nothing rather than someone else's rows. Migrations and the
  few lookups that resolve a credential *before* an org is known run as the
  other (`KISSOPS_PG_ADMIN_URL`).
- **Partitioned retention.** The tables that grow with event volume are
  partitioned by day, so expiring data is a `DROP TABLE` instead of deleting
  hundreds of thousands of rows.
- **Daily `pg_dump`.** Postgres runs in the compose stack, so the stack ships
  a `backup` service that dumps it every day. See [Backups](#backups).

## Backups

Both setups back themselves up every day and keep the newest 7 copies
(`KISSOPS_BACKUP_KEEP`) in `./backups` next to the compose file. The app runs
as UID 65532, so on Linux create that directory and give it to that user
once: `mkdir -p backups && sudo chown 65532:65532 backups`. That
directory is on the same machine: it protects you from a bad upgrade or a
corrupted file, not from losing the disk. Copy it somewhere else (rsync,
object storage, your existing backup tool).

| Setup | What runs | File |
|---|---|---|
| SQLite | the app itself, 10 minutes after start and then every 24h, with `VACUUM INTO` on a read-only connection (requests are not blocked) and an `integrity_check` of the copy | `kissops-<UTC>.db.gz` |
| Postgres | the `backup` service: `pg_dump -Fc`, checked with `pg_restore --list` | `kissops-<UTC>.dump` |

Take one now: `docker compose exec kissops /app/kissops backup` (SQLite), or
`docker compose -f docker-compose.pg.yml restart backup` (Postgres).

### Get paged when a backup is late or shrinks

Each backup is reported to backup monitoring as source `kissops-db`, like
any of your own backups:

1. In a project of your choice, declare the schedule in `kissops.yaml`:

   ```yaml
   backups:
     - source: kissops-db
       every: 24h
       grace: 6h
   ```

   or on the project's Backups page.
2. Put that project's DSN in `.env` as `KISSOPS_SELF_DSN`. The same variable
   also sends the server's own errors to that project.

A backup that does not arrive within `every + grace`, or arrives much
smaller than usual, opens an alert.

### Restore, SQLite

Stop the app, replace the database file in its volume, start. The `-wal` and
`-shm` files belong to the database you are replacing, so they go too:

```sh
docker compose stop kissops
docker run --rm -v "$(basename "$PWD")_kissops-data:/data" -v "$PWD/backups:/b:ro" alpine:3 \
  sh -c 'rm -f /data/kissops.db-wal /data/kissops.db-shm &&
         gunzip -c /b/kissops-20261008T031000Z.db.gz > /data/kissops.db &&
         chown 65532:65532 /data/kissops.db'
docker compose -f docker-compose.pg.yml start kissops
```

### Restore, Postgres

Into the running database, replacing what is there. On a new machine, start
the stack once first: the app's first start creates the `kissops_app` and
`kissops_admin` roles the dump grants to.

```sh
docker compose -f docker-compose.pg.yml stop kissops
docker compose -f docker-compose.pg.yml exec -T postgres pg_restore -U kissops -d kissops --clean --if-exists \
  < backups/kissops-20261008T031000Z.dump
docker compose -f docker-compose.pg.yml start kissops
```

## Behind your own reverse proxy

The compose file ships Caddy, but any reverse proxy works. It must:

- Forward the `Host` header unchanged. Cross-origin writes are refused by
  comparing `Origin` with `Host`, and a rewritten host refuses your own users.
- Match `BASE_URL`, the exact public origin, `https://ops.example.com`.
- Have its address range in `KISSOPS_TRUSTED_PROXIES`, so login throttling
  sees the client's address rather than the proxy's. The compose file sets
  `172.16.0.0/12` for Caddy.

The app sets `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
`Permissions-Policy` and `Cross-Origin-Opener-Policy` itself, and HSTS when
`BASE_URL` is https. Public status pages send a strict Content-Security-Policy;
the app's other pages have none yet.

API keys act as an org admin for projects, monitors, alerts and channels;
only owners and admins can create one, and a key cannot manage members or
other keys. To rotate: create a new key, update the CI secret, delete the old
one.

## Log archive

Every closed hour of audit logs, and access or app logs if you ask for them,
is copied to an S3-compatible bucket as one gzip JSON Lines object, about two
hours after the hour ends, with a SHA-256 per object chained to the one
before it. `gunzip` and `jq` read the files; no KissOPS code is needed to
audit them. Archived hours stay searchable from the Logs page.

```sh
KISSOPS_ARCHIVE_ENABLED=true                      # off by default
KISSOPS_ARCHIVE_ENDPOINT=https://s3.fr-par.scw.cloud   # e.g. Scaleway; any S3-compatible endpoint
KISSOPS_ARCHIVE_REGION=fr-par
KISSOPS_ARCHIVE_BUCKET=kissops-logs
KISSOPS_ARCHIVE_PREFIX=                           # key prefix inside the bucket, optional
KISSOPS_ARCHIVE_CATEGORIES=access                 # extra categories; audit is always archived
KISSOPS_ARCHIVE_ACCESS_KEY=...                    # a key that can Put, Get and List, and nothing else
KISSOPS_ARCHIVE_SECRET_KEY=...
KISSOPS_ARCHIVE_PATH_STYLE=false                  # true for MinIO and anything without virtual-host buckets
KISSOPS_ARCHIVE_SSE=                              # "" or AES256, bucket-side encryption header
KISSOPS_ARCHIVE_SEAL_LAG=1h                       # how long after an hour closes before it is archived
KISSOPS_ARCHIVE_GRACE_DAYS=7                      # days past retention that unarchived hours survive prune
ARCHIVE_SECRET_KEY=                               # only to store per-org credentials from the UI
```

The key KissOPS holds must not be able to delete: the client has no delete
method, and the credentials should not have the right either. Immutability is
the bucket's job: Object Lock in compliance mode, plus versioning, is what
makes the audit trail impossible to alter, including by KissOPS.
`/settings/archive` checks both against the live bucket and prints the key
policy for Scaleway, AWS and MinIO.

## No route to the internet

On a host whose only way out is an HTTP proxy, name it:

```sh
KISSOPS_OUTBOUND_PROXY=http://10.0.0.1:3128        # http(s)://[user:pass@]host:port
KISSOPS_OUTBOUND_NO_PROXY=.lan,192.168.0.0/16      # still reached directly
```

Uptime probes, webhook channels, the archive bucket, SMS and voice providers,
the support intake and self-reporting then go through it; loopback and the
no-proxy list go direct. `HTTP_PROXY` and `HTTPS_PROXY` are ignored. KissOPS
does not resolve names it sends to the proxy, so give the proxy as an IP
address on a host with no DNS, and let the proxy enforce its own allowlist
(see [SECURITY.md](../SECURITY.md)). Email cannot go through an HTTP proxy.
The setting is refused with `DEPLOY_MODE=saas`.

A monitor the proxy refuses (`403`, `407`, `503`, or no proxy at all) reads
"not measured", never down; `502` and `504` mean the proxy could not reach the
target and count as down. A proxy that reports a dead target with another code
makes it read "not measured". DNS monitors that name a resolver need it in
`KISSOPS_OUTBOUND_NO_PROXY`. Refused hosts are in the server log
(`netguard: outbound proxy refused`), and the support bundle's
`outbound_proxy` check counts them.

## Desktop popups

On the Alerts page, **Desktop popups** switches browser notifications between
`off`, `mine` and `all`. The setting is per browser.

- `all`: every new alert in the current organisation, in projects you can see.
- `mine`: alerts that paged you by name or as the on-call person, and alerts
  assigned to you. Pages sent to a shared channel (team email, webhook) count
  under `all`, not `mine`.
- `test` shows a sample, to check the browser permission and your OS settings.

This is a convenience for a tab you keep open, not a pager:

- Popups arrive only while a KissOPS tab is open, and can lag up to a minute
  when the tab is in the background.
- Browser features that freeze background tabs (Chrome's Memory Saver) stop
  them without warning. Exclude your KissOPS site from those features.
- A focus mode or Do Not Disturb hides them.
- The instance must be served over HTTPS (or `localhost`).

For anything you must not miss, use a notification channel and an escalation
policy.

## Something is wrong with my install

Signed in as an owner, open **Instance health** in the menu
(`/settings/instance`). It shows the version, commit and build time, runs the
diagnosis against the live server, and has a **Download support bundle**
button. Because the bundle is collected from the running server, the checks
that depend on worker heartbeats (a stalled pruner, an exhausted pool, clock
skew, a worker that stopped) can run, which a one-shot command cannot do. A
**Send to KissOPS support** button appears only when an intake is configured
(`KISSOPS_SUPPORT_URL`); a fresh self-hosted install has none.

Without a browser session, on an air-gapped box or from a script, diagnose it
from the command line:

```sh
docker compose run --rm kissops support-bundle --check
```

It prints what it found and what to do about it, and writes nothing. It needs
no network: the rules are compiled into the binary.

To write a bundle, mount a directory for it, then read it before you send it
anywhere. It is a gzipped tarball of JSON and text, and carries no org names,
user names, project names, URLs, tokens or event data. Secrets appear as
`"set"` or `"unset"`, never by value.

```sh
mkdir -p bundle && sudo chown 65532:65532 bundle        # Linux: the app's user writes it
docker compose run --rm -v "$PWD/bundle:/out" kissops \
  support-bundle --out /out/kissops-support.tar.gz
sudo chown -R "$(id -u):$(id -g)" bundle                # and you read it
tar tzf bundle/kissops-support.tar.gz
tar xzf bundle/kissops-support.tar.gz -O config.json
```

Without `-v` and `--out`, the bundle is written inside the container and
`--rm` deletes it with the container. The container runs as UID 65532 and
writes the bundle mode `0600`, hence the two `chown` lines on Linux; Docker
Desktop on macOS maps ownership to your user and needs neither.

Outside Docker, the same commands are `kissops support-bundle --check` and
`kissops support-bundle --out PATH`.
