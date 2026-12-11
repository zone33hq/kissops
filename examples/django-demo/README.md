# KissOPS — Django demo stack

A small ecommerce-ish Django site (Atelier) plus three sidecars that drive
realistic traffic, cron pings and backup reports into KissOPS. Use it for
live demos, soak-testing the ingest pipeline, and as a fixture for the
grouping normalizer.

```
+---------+        +---------+        +----------+
| traffic | -----> |   web   | -----> |  kissops  |  <-- you log in here
+---------+        +---------+        +----------+
                                          ^
+---------+        +---------+           |
|  crons  | ------> |         | ---------+   (/v1/ping/<name>)
+---------+         | kissops  |
+---------+         |         |
| backups | ------> |         | ---------+   (/v1/backup/report)
+---------+        +---------+
```

Every component reads exactly one secret, `KISSOPS_DSN` — set it once in
`.env` and the storefront, its logsink, its alert emitter, the cron pingers
and the backup sidecar all pick it up.

## Quick start

`kissops.yaml` in this directory declares the project's monitors and backup
sources as code — see [DSN format](#dsn-format) for what the resulting
`KISSOPS_DSN` looks like.

```sh
cd examples/django-demo

# 1. First boot: save a generated cookie secret to .env, then bring up
#    kissops alone, so kissops-cli apply has a server to talk to.
echo "COOKIE_SECRET=$(openssl rand -base64 48)" >> .env
docker compose up -d --build kissops

# 2. Point the CLI at it (admin@example.com / demo-admin-1234 by default —
#    override with INIT_ADMIN_EMAIL / INIT_ADMIN_PASSWORD).
kissops-cli login --host http://localhost:8080

# 3. Apply kissops.yaml: creates the project, its uptime/cron monitors and
#    backup sources, and writes KISSOPS_DSN to .env (COOKIE_SECRET, already
#    there, is kept as-is). Both URLs are the ones the containers use, by
#    compose service name: the DSN points at kissops:8080, and PROBE_URL, the
#    storefront's own health check, at web:8000 (it goes green once `web` is up).
PROBE_URL=http://web:8000 kissops-cli apply --ingest-url http://kissops:8080 --out .env

# 4. Bring up the whole stack.
docker compose up --build
```

Re-running the step 3 command any time kissops.yaml changes keeps the server
in sync; `KISSOPS_DSN` itself never changes unless you pass `--rotate`.

Within a minute or two you'll see in the KissOPS UI:
- a handful of error groups (`KeyError`, `OutOfStockError`,
  `PaymentGatewayError`, `SearchBackendTimeout`, `FeatureFlagMisconfiguration`,
  `DatabaseConnectionLost`, `InvalidWebhookSignature`, `ZeroDivisionError`,
  `NotImplementedError`, `TypeError`)
- request volume growing steadily on each group
- the `django-uptime` check, `django-healthy` monitor staying green, and
  `django-flaky` going stale after ~5 minutes
- backup reports for `django-postgres-nightly` (always OK) and
  `django-media-weekly` (flaps OK ↔ LATE)

## Containers

| Service | What it does |
|---|---|
| `kissops` | KissOPS binary, self-hosted SQLite, exposed on `:8080`. |
| `web` | Django storefront (`Atelier`) — home, shop, blog, cart, checkout, search, account, slow/leak endpoints. Sentry SDK, log shipping and alert emission all read `KISSOPS_DSN`. |
| `traffic` | Loops at `TRAFFIC_RPS` requests/sec hitting the storefront with a weighted route mix (~80% golden path, ~20% routes that intentionally raise). |
| `crons` | Pings `django-healthy` forever every `PING_EVERY_SECONDS` (default 60s), and pings `django-flaky` for `FLAKY_RUN_MINUTES` (default 5) then goes silent — useful to demo a missed-cron alert. Both monitor names must already exist on the server (`kissops.yaml`). |
| `backups` | Posts two synthetic backup sources on a 4h cadence: `django-postgres-nightly` (always healthy, text format) and `django-media-weekly` (~60% of cycles deliberately skipped, JSON format). Their expected cadence + grace come from `kissops.yaml`, not the sidecar. |

## Tuning

- **Traffic rate:** `TRAFFIC_RPS` in `.env` (default `2`). Bump to 10–20 for
  a busier demo. Set `TRAFFIC_RUN_SECONDS` if you want it to stop after a
  bounded run.
- **Failure mix:** edit `shop/views.py` — each route's failure probabilities
  are inline constants. The custom exception classes at the bottom of that
  file are what drive the distinct error groups.
- **Cron cadence:** `PING_EVERY_SECONDS` in `.env` — keep it under the
  `every`/`grace` declared for `django-healthy`/`django-flaky` in
  `kissops.yaml`, or re-apply the file to match.
- **Backup cadence:** `BACKUP_HEALTHY_EVERY_SECONDS`, `BACKUP_FLAKY_EVERY_SECONDS`,
  `BACKUP_FLAKY_DROP_RATE` in `.env`. Don't drop these to minutes: a report
  every few minutes buries the Backups page in datapoints and flaps the LATE
  badge into an alert storm — keep `kissops.yaml`'s backup `every`/`grace` in
  step if you do.

## Manual ad-hoc requests

The traffic bot is enough for a continuous signal. For a one-shot demo:

```sh
# 50 different UUIDs → 1 group
for i in $(seq 1 50); do
  curl -s "http://localhost:8000/api/orders/$(uuidgen)/" > /dev/null
done

# 200 checkout attempts (~5–10% raise)
for i in $(seq 1 200); do curl -s http://localhost:8000/checkout/ > /dev/null; done

# Slow request — for vitals + log demo
curl http://localhost:8000/slow/
```

## DSN format

`kissops-cli apply` prints (and, with `--out .env`, writes):

```
KISSOPS_DSN=http://<ingest_token>@kissops:8080/<dsn_id>
```

- `<ingest_token>` — secret that authenticates every ingest surface below.
  Resolves the tenant.
- `<dsn_id>` — per-project positive integer; Sentry SDKs hard-require it
  to be numeric. Visible in the UI and the JSON API.

`KISSOPS_DSN` is a server-side secret: never ship it in a browser or mobile
bundle — it can send pings and open alerts that page on-call.

Every component in this demo parses `KISSOPS_DSN` itself (`shop/kissops_dsn.py`
inside the Django app; a small inline parser in `crons/run_pingers.py` and
`backups/run_backups.py`, which build from separate Docker contexts) — split
the userinfo out as the token, and everything up to the DSN id as the base
URL.

## Ingest endpoints

- `POST /api/<dsn_id>/store/` — legacy single-JSON-event (Sentry SDK 1.x).
- `POST /api/<dsn_id>/envelope/` — modern envelope (Sentry SDK 2.x default).
  Envelope is parsed; only the `event` item is consumed.
- Both accept `Content-Encoding: gzip`.

### Logs

`shop/logsink.py` (Python `logging` records, category `app`/`audit`) and
`shop/access_middleware.py` (one row per HTTP request, category `access`)
both derive their base URL and token from `KISSOPS_DSN` — no extra
configuration needed. Within ~2 seconds of `docker compose up`, requests land
at `/v1/logs/app` and `/v1/logs/access`. Static-asset rows (CSS/JS/PNG/etc.)
are dropped on ingest but flash through the firehose tagged `⛔ DROPPED · access`.

### Alerts

`shop/alerts_emit.py` posts to `/v1/alerts` with the `KISSOPS_DSN` ingest
token as the Bearer credential — the server routes it straight to the
project's own escalation policy, so no separate routing key is needed for
this demo. (`kissops.yaml` still declares `alerts: {routing_keys: []}`: an
empty *managed* list, so `kissops-cli apply --prune` can revoke any stale keys a
previous provisioning run left behind.)

The `account` and `webhook` views emit alerts directly into the firehose.
Look at `/alerts` in the UI to see them open + ack + resolve.

### Backups

The `backups` sidecar posts mock backup reports for two sources — see
[Containers](#containers) and [Tuning](#tuning) above. Their expected
cadence + grace (the OK/LATE badge on `/backups?project=<id>`) are declared
in `kissops.yaml` and set by `kissops-cli apply`, not registered by the sidecar
itself.

To post a backup report from your own scripts, `POST /v1/backup/report`
with the same Bearer ingest token:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Source: postgres-nightly" -H "Content-Type: text/plain" \
  --data "pg_dump completed" \
  http://localhost:8080/v1/backup/report
```

## Browser errors

The storefront's JavaScript reports through `KISSOPS_PUBLIC_DSN`, the
browser-safe key `kissops-cli apply` emits because `kissops.yaml` declares a
`browser:` section. Unlike `KISSOPS_DSN`, it is not built from
`--ingest-url`: `http://kissops:8080` is a compose service name only the `web`
container can resolve, while your browser needs the host you logged in with
(`http://localhost:8080`), which is where the public DSN points by default.
It reaches the page through one door: `settings.py`
reads it, `shop/context_processors.py` exposes it as `kissops_public_dsn`,
and `_base.html` puts it in `<meta name="kissops-dsn">` for `Sentry.init`.
`KISSOPS_DSN` never reaches a template.

To see it work: open the storefront with `?js-error=1`, or click "Break the
page" in the footer. The error appears in the project's errors list with a
"browser" badge. The traffic bot never executes JavaScript, so browser
errors only come from a real browser.
