# Integrating your application with KissOPS

One file describes your monitoring, one command applies it, and your
application gets **one secret**. This guide takes an existing application —
any language, any host — from nothing to errors, logs, uptime, cron
heartbeats, backup reports and alerts that actually reach a human.

It assumes a running KissOPS instance. For what the product does, see
[`FEATURES.md`](./FEATURES.md); this is the how-to-wire-it-up guide.

Working example: [`examples/django-demo/`](./examples/django-demo/) is a real
application integrated this way. If you are an AI agent doing this for
someone, read [For agents](#for-agents) first — it is the short, strict
version, and it tells you what to look for in an unfamiliar repository.

---

## Quickstart

Five minutes, no CI required.

```sh
# 1. Install the CLI (checksum verified; Linux and macOS, amd64 and arm64)
curl -fsSL https://your-kissops-host/dl/install-cli.sh | sh

# 2. Log in once. Trades email + password for an API key; the password is
#    never stored. Needs an owner or admin account.
#    Magic-link or SSO account? See "Logging in without a password" below.
kissops-cli login --host https://your-kissops-host

# 3. Write a starter kissops.yaml (slug defaults to the directory name)
kissops-cli init

# 4. Edit it, then check it offline — no network, no token needed
kissops-cli validate

# 5. See what would change, then do it
kissops-cli apply --dry-run
kissops-cli apply --out .env
```

### Logging in without a password

`kissops-cli login` prompts for a password, so it cannot be used with a
magic-link or SSO-only account — those have no password set at all. Create
the key in the browser instead, then save it:

```sh
# Sign in by magic link, go to Settings → API keys, create one, then:
kissops-cli login --host https://your-kissops-host --token kops_...
```

`--token` writes the key to `~/.kissops/config.json` and skips the login
entirely. Setting `KISSOPS_TOKEN` in the environment works too, and is what
CI uses. Creating an API key requires an owner or admin account either way.

`--out .env` upserts `KISSOPS_DSN` into that file, keeps every other line,
and sets mode `0600`. Paste that one value into your host's environment
panel and you are done. Re-running `apply` never changes it — only
`--rotate` does.

Verify: run `kissops-cli apply --dry-run` again. It should report no changes.

---

## The one secret

Everything your application sends uses a single environment variable:

```
KISSOPS_DSN=<scheme>://<ingest-token>@<host>[:port][/prefix]/<dsn_id>
```

The token is the DSN's userinfo. The **base URL** is everything up to, but
not including, the last path segment (the DSN id).

This one value covers errors, logs, cron pings, backup reports, host metrics
and alerts. There is no second credential to distribute.

> **It is a server-side secret.** It can open alerts that page whoever is
> on call. Never ship it in a browser bundle, a mobile app, or any artifact
> a user can read. Treat it exactly like a database password.

Browsers and mobile apps get a **public DSN** instead — created on the
project page, or declared in `kissops.yaml`. See
[Frontend errors](#frontend-errors-public-dsn).

`kissops-cli apply` also emits `KISSOPS_ALERT_ROUTING_KEY_<NAME>` for each
routing key you declare. When `browser:` is declared it also emits
`KISSOPS_PUBLIC_DSN`, which is not a secret. `--output json` additionally
exposes `KISSOPS_INGEST_TOKEN`, `KISSOPS_INGEST_BASE_URL` and legacy
`KISSOPS_PING_URL_<NAME>` values, for setups that cannot parse a DSN.

### Two ways to present the credential

Both are correct; pick per call site.

**Shell one-liners — leave the token in the URL.** The userinfo makes curl
send HTTP Basic automatically:

```sh
curl -fsS "${KISSOPS_DSN%/*}/v1/ping/nightly-backup"
```

**Application code — parse the DSN, send a Bearer token.** Strip the
userinfo from the base URL and pass the token in a header:

```
Authorization: Bearer <ingest-token>
```

[`examples/django-demo/shop/kissops_dsn.py`](./examples/django-demo/shop/kissops_dsn.py)
is a ~20-line reference parser (returns `(base_url, token)`, never raises,
never echoes the DSN) you can port to any language.

---

## kissops.yaml

`kissops-cli init` writes a commented starter file. Add the schema header and
your editor will autocomplete and validate as you type:

```yaml
# yaml-language-server: $schema=https://your-kissops-host/schema/kissops.json
project: my-app
name: "My App"                   # display name, used only at creation

monitors:
  uptime:
    - name: website
      url: ${APP_URL}
      timeout: 10s               # 1s to 30s
      expected_status: 200
      method: GET                # GET, HEAD or POST
  cron:
    - name: nightly-job
      every: 24h
      grace: 30m

backups:
  - source: postgres-nightly
    every: 24h
    grace: 1h

alerts:
  notify:
    - email: oncall@example.com
    - slack: ${SLACK_WEBHOOK_URL}

browser:
  origins: [https://app.example.com]   # public DSN for browser SDKs
```

`kissops-cli schema` prints the JSON Schema; the instance also serves it at
`/schema/kissops.json`.

### The three rules that surprise people

**1. A section you omit is not managed.** Leave `backups:` out entirely and
KissOPS never touches your backup schedules. Declare a list and it becomes
managed: anything the file no longer names is *reported* on every apply, and
deleted only when you pass `--prune`. An empty list (`routing_keys: []`) is
still "managed" — that is how you prune leftovers.

**2. Unknown fields are rejected.** Decoding is strict. A plausible-looking
key that is not in the schema fails the file rather than being ignored. Do
not invent fields — check `kissops-cli schema`.

**3. Secrets are variables, never literals.** `slack`, `discord`, `teams`
and `webhook` values must be exactly one `${VAR}` reference. A literal URL
is refused, because `kissops.yaml` is meant to be committed.

### Variables

Any value may reference `${NAME}`. Resolution order:

1. the shell environment
2. a `.env` file next to `kissops.yaml` (like docker compose)

Only variables the file actually references are read. Nested variables are
not supported. Missing ones are reported together, not one per run.

---

## Wiring each signal

| Signal | Endpoint | How it is sent |
|---|---|---|
| Errors | `POST /api/<dsn_id>/envelope/` | Point any Sentry SDK at `KISSOPS_DSN` |
| Logs | `POST /v1/logs/{category}` | Bearer token, JSON lines |
| Uptime | — | KissOPS calls **you**; nothing to wire |
| Cron | `GET\|HEAD\|POST /v1/ping/{name}` | Your job pings on success |
| Deploys | `POST /v1/deploys` | Your CI marks a deploy, optionally holding notifications |
| Backups | `POST /v1/backup/report` | Your backup script reports |
| Host metrics | `POST /v1/agent/*` | [The agent](#host-metrics-the-agent), a daemon you install on the host |
| Alerts | `POST /v1/alerts` | Bearer token, or a routing key |

### Errors

Point your existing Sentry SDK at `KISSOPS_DSN` — no new dependency, no code
change beyond the config value.

Request compression is handled for you: ingest decodes `gzip` and `br`, the
two encodings Sentry SDKs send (brotli is their default whenever the
`brotli` package is installed). Nothing to pin, no `_experiments` to set.
An encoding KissOPS cannot decode is refused with `415` naming it, rather
than failing silently.

### Logs

Logs are not captured for you: the error SDK sends errors, not log lines.
Your application posts them, in batches, to one of **three categories**:

| Category | What belongs there | Hot retention¹ | Archived² |
|---|---|---|---|
| `app` | Application logging: warnings, job output, anything from your logger | 7 days | opt-in |
| `access` | One row per HTTP request | 3 days | by default |
| `audit` | Who did what to which object: logins, role changes, exports, deletions | 30 days | always |

¹ Self-hosted defaults, editable per org. ² When an archive bucket is
configured (`KISSOPS_ARCHIVE_ENABLED`); `KISSOPS_ARCHIVE_CATEGORIES`
(default `access`) adds `access`/`app`, `audit` is always archived.

**Retention on Postgres.** On Postgres, whole days are deleted once every
organisation on this instance has passed them. Raising a retention stops
future deletions at the next daily pass; days already deleted cannot be
restored. The first daily pass after upgrading on Postgres deletes the
backlog of old day partitions.

Any other category answers `404` — there is no custom category. Wiring only
`app` is the most common gap: the Logs page then shows nothing under
Access and Audit, and nothing says why.

```
POST /v1/logs/{app|access|audit}
Authorization: Bearer <ingest-token>
Content-Type: application/json

{"events": [
  {"ts": "2026-09-14T10:22:03.114Z", "level": "info", "source": "web-1",
   "raw": {"method": "GET", "route": "/orders/<uuid:id>/", "status": 200, "duration_ms": 41}}
]}
```

- `ts` — RFC 3339. Missing or unparseable: the server's receive time is used.
- `level` — `debug`, `info`, `warning`, `error`; lowercased on ingest.
- `source` — free text, usually the hostname or container name.
- `raw` — a string, or a JSON object (stored as compact JSON). Structured
  objects are what make `access` and `audit` searchable; prefer them.
- Answers `202` when accepted. Body limit 10 MiB, `gzip` and `br` accepted.

Send from a background thread or queue, batched (the reference handlers flush
every 1–2 seconds or 50–100 events) and best-effort: a log call must never
block a request or raise into it.

**Static assets on `access`.** Rows whose `raw` references a `.css`, `.js`,
`.map`, image or font file are dropped on ingest (per-project flag, on by
default). They are counted and flash through the firehose as
`⛔ DROPPED · access`, but are not stored. Skipping them client-side saves the
round trip.

#### What not to send

Logs are readable by every member of the org and are archived. Treat them
as leaving your application:

- **Access rows: log the route pattern, not the raw path, and never the
  query string.** Invitation, password-reset, magic-link and unsubscribe
  tokens live in paths and query strings; `request.get_full_path()` ships
  them all. Most frameworks expose the matched pattern (Django
  `request.resolver_match.route`, Rails `request.route_uri_pattern`,
  Express `req.route.path`), which also groups rows far better.
- **Audit rows: mirror what happened, after it is committed.** Emit from a
  post-commit hook (Django `transaction.on_commit`), so a rolled-back request
  does not leave a line for an action that never took place. If your database
  already holds the audit trail, it stays the source of truth; KissOPS is the
  searchable, archived copy.
- **No credentials, no request bodies, no free-form user content.** Client
  IPs are personal data; drop them where anonymity is a legal requirement
  (whistleblowing channels, for instance).

#### Reference implementation (Django)

In [`examples/django-demo/`](./examples/django-demo/):

- `shop/logsink.py` — a `logging.Handler`, one instance per category. Wire it
  in `LOGGING` and give `audit` its own logger with `propagate: False`, or
  audit lines also land in `app`:

  ```python
  "handlers": {
      "kissops_app":   {"class": "shop.logsink.KissOpsHandler", "category": "app"},
      "kissops_audit": {"class": "shop.logsink.KissOpsHandler", "category": "audit"},
  },
  "loggers": {
      "audit": {"handlers": ["kissops_audit"], "level": "INFO", "propagate": False},
  },
  ```

- `shop/access_middleware.py` — one `access` row per request. Put it first
  in `MIDDLEWARE` so it sees the final status and full duration. It is a demo:
  it logs `get_full_path()`; see [What not to send](#what-not-to-send)
  before copying it.

The logging config is per process. Celery workers, schedulers and management
commands need the same handlers in their own settings, or their logs never
leave the host.

Tokens are hex, the alphabet every Sentry SDK's DSN parser accepts (including
`@sentry/node`, which the same regex as `@sentry/browser` rejects `-` on) —
so `KISSOPS_DSN` works unedited no matter which SDK reads it.

### Frontend errors (public DSN)

The server DSN never goes to a browser. Create a public DSN on the project
page (Project → Public DSN → Create) — or declare one in `kissops.yaml` —
list the origins your pages are served from, and point the browser SDK at
it:

```js
import * as Sentry from "@sentry/browser";
Sentry.init({ dsn: import.meta.env.VITE_KISSOPS_PUBLIC_DSN, environment: "production" });
```

Declare it instead of clicking:

```yaml
browser:
  origins: [https://app.example.com]
```

`kissops-cli apply` keeps one public key named `kissops:browser` with those
origins and emits `KISSOPS_PUBLIC_DSN` next to `KISSOPS_DSN`. It is not a
secret: put it in `VITE_KISSOPS_PUBLIC_DSN`, `NEXT_PUBLIC_KISSOPS_PUBLIC_DSN`
or your `.env.example`. Origins are exact (`https://app.example.com`) or a
host wildcard (`*.example.com`); an empty list accepts any origin, which is
what a mobile app needs. An origin in `kissops.yaml` must be exactly
`scheme://host[:port]` or `*.host` — stricter than the UI, which only
requires a `://` or a `*.` prefix — so `http://[::1]:3000` and hosts with a
`_` are refused. If a `kissops:browser` key is edited in the UI to an origin
that fails that stricter check, `kissops-cli export` fails validation until it
is fixed.

`KISSOPS_PUBLIC_DSN` points at the host you gave `kissops-cli login` / `--host`,
which visitors' browsers must reach over the page's scheme; when your app
talks to KissOPS over a private `--ingest-url` (a compose service name, a VPC
address), that is exactly what you want — the two DSNs name the same project
on two different bases. Override with `--public-ingest-url` if the public
address differs from your API host.

Server-rendered pages (Django, Rails, HTMX) expose it through one narrow
door: a setting read from `KISSOPS_PUBLIC_DSN`, a context processor that
exposes only that name, and a `<meta name="kissops-dsn" content="…">` tag in
the base template. Then load the SDK and initialise it:

```html
<meta name="kissops-dsn" content="{{ kissops_dsn }}">
<script src="https://browser.sentry-cdn.com/8.55.0/bundle.min.js" crossorigin="anonymous"></script>
<script>
  Sentry.init({ dsn: document.querySelector('meta[name=kissops-dsn]').content });
</script>
```

The `<script src>` is the step that makes `Sentry` exist; without it
`Sentry.init` throws `ReferenceError`. If you build with a bundler instead,
`npm i @sentry/browser`, `import * as Sentry from "@sentry/browser"`, and drop
the CDN script tag. For HTMX, one listener on `htmx:responseError` calling
`Sentry.captureMessage` turns failed partial loads into browser errors.

**Ad blockers block this traffic, silently.** The `?sentry_key=` query
parameter and the `/envelope/` path are exactly what many blocklists match on,
and `browser.sentry-cdn.com` is a known script-blocker target — this is true
of Sentry itself, not specific to KissOPS. Both failure points fail without a
console error, so if a browser error you expect never arrives, disable your ad
blocker before assuming the integration is broken. To collect from users who
block it, self-host the SDK bundle on your own origin.

A public DSN can only send error events, at most 120 a minute, bodies
capped at 1 MiB, and only from the listed origins. Anyone can read it, so
anyone can send events with it: that is the deal every error tracker makes
with browsers. The origin allowlist is abuse reduction, not a boundary —
`Origin` is trivially forged outside a browser — so treat the key as leaked
regardless. If a flood opens a spike alert, revoke the key and create a
new one; the server DSN is untouched.

`@sentry/browser` does not send `contexts.browser`/`contexts.os` — Sentry
derives those server-side — so browser and OS tags are filled from the
ingest request's own User-Agent header instead, whenever the SDK does not
supply them directly.

The existing error-spike alert (more than 10 error events in 5 minutes per
project) counts browser events the same as backend ones, so a bad frontend
deploy on a busy site pages whoever the project's policy names — the same
way a backend regression would. A busy frontend that wants its own noise
budget should get its own project and policy rather than sharing one with
the backend.

If you paste the **server** DSN into a page by mistake, the first request is
refused with `server DSN used from a browser: create a public DSN in the
project page`, the project page shows a red banner, and a warning alert opens
until you rotate the token. A bundle that already shipped has leaked the
secret: rotate first, fix the page second.

### Uptime

Declare it in `kissops.yaml` and stop. KissOPS probes the URL on a schedule.
The only requirement is that your instance can reach the URL — check
firewalls and load-balancer IP allowlists for private deployments.

### Cron heartbeats

Your job pings **after it succeeds**. A missing ping past `grace` opens an
alert:

```sh
your-backup-command && curl -fsS "${KISSOPS_DSN%/*}/v1/ping/nightly-backup"
```

The `{name}` is the monitor `name` from `kissops.yaml`. `kissops-cli apply`
prints the exact curl line for every cron monitor you declare.

### Deploys

Call it from CI just before the deploy starts:

```sh
curl -fsS -X POST "${KISSOPS_DSN%/*}/v1/deploys" -d release="$(git rev-parse --short HEAD)" -d snooze=5m
```

The snooze has to be in place before the restart, so choose it to cover the
restart. Both parameters are optional. `release` (up to 200 characters) names
what was deployed; the deploy shows on the project's warroom timeline. `snooze` is
a duration up to 30m that holds the project's notifications while the deploy
settles; it never shortens a snooze that is already running, and alerts are
still recorded. Use the server DSN: a public DSN is refused.

### Host metrics (the agent)

Errors, logs, uptime and cron need no daemon. **Host vitals — CPU, memory,
disk, hardware and OS inventory — need the agent**: one static Go binary
that binds no port and is purely outbound.

The Hosts page prints a ready-to-paste command for your instance. The
systemd install:

```sh
curl -fsSL https://your-kissops-host/dl/install-agent.sh | \
  KISSOPS_INGEST_URL=https://your-kissops-host \
  KISSOPS_INGEST_TOKEN=<token> \
  sudo -E bash
```

> This is a **different installer** from the CLI's. `/dl/install-agent.sh` is the
> agent and needs root; `/dl/install-cli.sh` is the `kissops-cli` and never
> uses sudo. Do not mix them up.

It installs `/usr/local/bin/kissops-agent`, writes `/etc/kissops-agent.env`
(mode `0600`) and a `kissops-agent.service` unit, then enables it.
Re-running upgrades the binary and preserves your env file and agent id.
Remove it with `sudo bash install-agent.sh --uninstall` (it leaves the env file,
because that holds your token).

It runs as root, which is a reasonable thing to be careful about. The
checksum-verified path:

```sh
curl -fsSL https://your-kissops-host/dl/install-agent.sh -o install-agent.sh
curl -fsSL https://your-kissops-host/dl/install-agent.sh.sha256 | sha256sum -c
less install-agent.sh
```

#### The agent and the one secret

The agent **binary** accepts `KISSOPS_DSN` and derives the ingest URL and
token from it. The **installer script** does not — it requires
`KISSOPS_INGEST_URL` and `KISSOPS_INGEST_TOKEN` and refuses to run without
both. Two ways to reconcile that with `kissops-cli apply`:

- Ask for the two values it wants: `kissops-cli apply --output json` exposes
  `KISSOPS_INGEST_BASE_URL` and `KISSOPS_INGEST_TOKEN` next to the DSN.
- Or install once, then put `KISSOPS_DSN=…` in `/etc/kissops-agent.env`
  instead. The unit loads that file (`EnvironmentFile=`) and the binary
  prefers the DSN — so the host keeps exactly one secret.

**What actually goes over the wire.** The agent never sends the DSN. It
parses it, keeps the token from the userinfo, drops the dsn id, and
authenticates with `Authorization: Bearer <ingest-token>` — the same project
ingest token that logs, alerts, backups and pings use. That is why host
vitals show up under that project: the server files the host against the
token's project. It also means an agent on a host holds a credential that
can write logs and open alerts for that project, which is why the env file
is `0600`.

> **Precedence trap.** `KISSOPS_DSN` is consulted only when *both*
> `KISSOPS_INGEST_URL` and `KISSOPS_INGEST_TOKEN` are empty. Set just one of
> them and the DSN is ignored entirely — the agent then exits with
> `KISSOPS_INGEST_TOKEN is required` (or `..._URL`). Set both, or neither.

#### In a container

The agent has to see the host rather than its own namespace:

```yaml
kissops-agent:
  image: your-registry/kissops-agent:TAG
  restart: unless-stopped
  pid: host
  network_mode: host
  environment:
    KISSOPS_DSN: ${KISSOPS_DSN}
    KISSOPS_DISK_PATH: /host        # the host disk, not the overlay rootfs
    KISSOPS_DISABLE_UPDATES_CHECK: "1"
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock:ro   # optional, see below
    - /etc/os-release:/etc/os-release:ro
    - /:/host:ro
    - kissops_agent_data:/var/lib/kissops-agent
```

`pid: host` and `network_mode: host` make `/proc` and the network counters
report the machine. The agent binds no port, so host networking collides
with nothing.

The Docker socket is needed only to list containers and read their stats —
drop that line and everything else still works. Be deliberate about it:
`:ro` does **not** restrict the Docker API, so anything that can reach the
socket can control the daemon. Mount it only if you want container metrics.
The agent image runs as UID 65532, so it also needs the socket's group:
add `group_add: ["<gid>"]` to the service, with the group id from
`stat -c %g /var/run/docker.sock` on the host. Without it the agent reports
"permission denied on the socket" once and leaves container metrics off.

**One agent reports to exactly one destination** — there is no fan-out. Its
identity is a UUID persisted under `/var/lib/kissops-agent`, so give every
agent its own volume: two agents sharing one volume report as the same host.

A machine redeployed with a fresh disk gets a new UUID. When it keeps its
hostname, KissOPS replaces the old host row automatically and the charts run
across the redeploy. **Never bake `/var/lib/kissops-agent/agent_id` into an
image**: every clone would share one id and flap as a single host. If your
hostnames change on every deploy, set `KISSOPS_AGENT_ID` (a role name such as
`web-1`, from cloud-init) — the id file is then neither read nor written. A
host that is gone for good pages as offline after 15 minutes; remove it with
**Forget** on its detail.

#### Tuning

| Variable | Default |
|---|---|
| `KISSOPS_DISK_PATH` | `/` |
| `KISSOPS_METRICS_INTERVAL` | `60s` |
| `KISSOPS_HARDWARE_INTERVAL` | `5m` |
| `KISSOPS_INVENTORY_INTERVAL` | `12h` |
| `KISSOPS_HTTP_TIMEOUT` | `15s` |
| `KISSOPS_AGENT_ID_PATH` | `/var/lib/kissops-agent/agent_id` |
| `KISSOPS_AGENT_ID` | unset (fixed id; skips the id file) |
| `KISSOPS_DISABLE_UPDATES_CHECK` | unset |

The agent is **not** declared in `kissops.yaml` — it registers itself the
first time it reports. There is nothing to add to the file for it.

### Alerts

Without `alerts.notify` or `alerts.policy`, an opened alert **pages nobody**.
This is the single most common integration mistake — monitoring looks
configured and silently reaches no one.

`notify` accepts `email`, `slack`, `discord`, `teams`, `webhook` and
`oncall` (the name of an existing rotation). KissOPS keeps a policy named
`kissops:<project>` and its channels in sync with the file.

> Objects named `kissops:*` are managed by `kissops.yaml`. Edits made to them
> in the UI are overwritten on the next apply. That is GitOps behaviour, and
> it is deliberate.

---

## With CI

Copy [`examples/ci/github-actions.yml`](./examples/ci/github-actions.yml)
to `.github/workflows/kissops.yml`. It plans on pull requests, applies on
`main`, and runs a weekly drift check.

Configure once:

| Kind | Name | Value |
|---|---|---|
| variable | `KISSOPS_HOST` | your KissOPS URL |
| variable | `APP_URL` | what `${APP_URL}` resolves to |
| secret | `KISSOPS_TOKEN` | `kissops-cli apikey create --name github-ci \| gh secret set KISSOPS_TOKEN` |
| secret | `SLACK_WEBHOOK_URL` | if your file references it |

In GitHub Actions, `kissops-cli apply` automatically masks every secret in the
log, appends `KISSOPS_DSN` to `$GITHUB_ENV` for later steps, and writes the
plan to the job summary.

**`KISSOPS_DSN` never needs to be stored in CI.** It is identical on every
run, so the apply step produces it and the deploy step consumes it.

Drift detection: `kissops-cli apply --dry-run --detailed-exitcode` exits **2**
when changes are pending — someone edited the monitoring in the UI.

---

## Adopting an existing project

Already configured things by hand? Generate the file from live state:

```sh
kissops-cli export --project my-app -o kissops.yaml
```

Secrets become `${...}` placeholders, and the variables you must define are
listed on stderr. Round-trip check:

```sh
kissops-cli apply --dry-run    # should report no changes
```

---

## Agencies

Running KissOPS for several clients? One org, one project per client. Clients
stay separated by project scope, not by giving each client its own org.

- Create a project per client inside your own org (`kissops-cli apply`, or
  **+ New project**).
- Invite the client's own staff as **viewer**, scoped to their project only
  (Members → set their project scope). They see their project; nothing else.
- Your own team keeps org-wide access across every client's project.
- Need a fully separate account for a client — their own billing, their own
  admins? Give them their own org instead: **+ New organization** in the org
  switcher, then invite them into it directly.

The org switcher (top of the chrome, SaaS only) is for people who belong to
more than one org themselves — a freelancer working for two companies, or
your own staff who also sit inside a client's org. It is not the per-client
mechanism above.

---

## Logs of KissOPS itself (SIEM)

KissOPS writes its own log to stderr. Set `KISSOPS_LOG_FORMAT=json` and every
line becomes one JSON object (`time`, `level`, `msg`, plus named fields such as
`err` or `org`), which any collector that tails container output (Vector,
Fluent Bit, the Datadog or Splunk agent, journald) ingests without parsing
rules. Nothing else to configure, and nothing leaves the box unless your
collector sends it.

Warnings and errors are also kept inside KissOPS: the newest 200, for at most
30 days, on **Settings → Instance health**. On a SaaS deploy that page is
limited to `KISSOPS_INSTANCE_ADMINS`.

---

## Monitor KissOPS with KissOPS

An instance cannot page anyone about its own death, so the dependable setup
uses a second KissOPS (or our hosted one) as the watcher. On the watcher,
create a project for the watched instance, then:

1. **Uptime**: an uptime monitor on `https://<watched>/healthz` (expects 200,
   no auth).
2. **Host**: install the agent on the watched box with that project's DSN
   (Settings → Hosts shows the command). Disk, memory and load arrive as host
   metrics.
3. **Errors**: set `KISSOPS_SELF_DSN=<that project's DSN>` on the watched
   instance and restart it. Its own errors and HTTP handler panics become
   error groups in that project, at most one event per call site per minute,
   and go through the project's alert routing like any app's errors.

On a single air-gapped box, point `KISSOPS_SELF_DSN` at a project on the same
instance: its errors then reach your existing email/SMS/pager routing. Only a
complete outage stays silent, which is what step 1 from any other machine
covers.

Everything the instance logged about itself is also on **Settings → Instance
health**, with a count of what was forwarded and dropped.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `missing variables: X (set them in your shell or in .env)` | Referenced `${X}` is undefined. Export it, or add it to `.env` next to the file. |
| A field is rejected as unknown | Strict decoding. The key is not in the schema — run `kissops-cli schema`. |
| `invalid duration: want a value such as 30s, 5m or 4h` | Durations are `30s`, `5m`, `4h`. |
| `... must be a whole number of seconds` | Sub-second durations are not supported. |
| `timeout ... must be between 1s and 30s` | Omit it for the 10s default. |
| `expected_status ... must be between 100 and 599` | Use a real HTTP status. |
| `method ... must be GET, HEAD or POST` | Only those three. |
| A webhook URL is refused | Use exactly one `${VAR}`; literals are refused because the file is committed. |
| `alerts.policy must not be empty` | Remove the key to leave the policy unchanged. |
| Alerts fire but nobody is paged | No `notify` and no `policy`. See [Alerts](#alerts). |
| Cron monitor alerts though the job runs | The ping never happens. Usually `KISSOPS_DSN` is defined in CI or on the host but **never reaches the process** — check that the container or unit actually receives the variable. |
| Errors never arrive | The SDK DSN is not `KISSOPS_DSN`, or egress to the host is blocked. |
| `415` on ingest | The client compressed the body with something other than gzip or brotli. The response names the encoding. |
| `404` on `/v1/logs/...` | The category is not `app`, `access` or `audit`. There are no custom categories. |
| Logs page shows app logs but no Access or Audit | Nothing posts to those categories. Error SDKs and a generic log handler only feed `app`; see [Logs](#logs). |
| Audit lines also appear under `app` | The audit logger propagates to root. Set `propagate: False` on it. |
| Access rows with static files never show up | Dropped on ingest by design (see [Logs](#logs)). |
| Uptime check fails, site is up | KissOPS cannot reach the URL: firewall, or the load balancer's IP allowlist. |
| Every apply shows the same change | Something rewrites a `kissops:*` object between runs — usually a UI edit. |

---

## What KissOPS removes at ingest

Before an error, transaction, log line, alert or backup report output is
grouped, stored, archived or shown in the live tail, KissOPS removes what it
can recognise as a credential. Removed values become `[Filtered]`:

- **by name, in structured data:** request headers (`Authorization`,
  `Cookie`, `X-Api-Key`, …) and body fields (form-encoded, or a JSON
  object/array body sent as a string), `extra`, `tags`, frame variables,
  breadcrumb data, alert payloads and the fields of JSON log lines.
  A name matches when one of its segments, split on `_`, `-`, `.`, `:`,
  space and camelCase, is a credential word — for example password, passwd,
  pwd, secret, token, api key, auth, credential, session, csrf, cookie, jwt,
  signature, sig, private key, access key, account key, sentry key, cvv,
  card number. `access_token` and `apiKey` match; `tokens_used` and `author`
  do not. The whole value goes, whatever its type, except booleans and
  nulls.
- **request cookies**, replaced whole.
- **query parameters with such a name**, in any URL (including a URL
  fragment, `#access_token=…`), in the Sentry `query_string` and in a
  form-encoded Sentry request body: `?token=abc&lang=fr` becomes
  `?token=[Filtered]&lang=fr`.
- **credential shapes, in what is scanned as text** — messages, exception
  values, code context lines, frame file paths, URLs, the string values of
  headers/tags/extra/frame vars/body fields, breadcrumb messages and data
  values, log lines, alert title/summary/payload, and backup report output;
  not identifiers such as exception type, function/module names, release,
  environment, log source or map keys: `Bearer <token>` and
  `Basic <base64>` (the scheme word stays), JWTs, PEM, OpenSSH and PGP
  private key blocks, `https://user:pass@host` userinfo, Slack
  (`hooks.slack.com/services|workflows|triggers/…`) and Discord
  (`discord(app).com/api/[v<n>/]webhooks/…`) webhook URLs, keys with a
  well-known prefix (`kops_`, `kagt_`, `sk_live_`, `sk_test_`, `rk_live_`,
  `rk_test_`, `whsec_`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`, `glpat-`, `xox[abprs]-`, `sk-ant-`, `sk-proj-`,
  `sk-svcacct-`, `sk-admin-`, `npm_`, `AKIA`, `AIza`, SendGrid `SG.`), and
  card numbers written as one run of 13-19 digits or as 4-4-4-4 / 4-6-5
  groups, with a payment-network prefix, that network's length and a valid
  Luhn checksum.

This is not configurable.

### What it does not do

- It does not read `key=value`, `key: value` or JSON fragments in free text.
  `login failed password=hunter2` in a plain-text log line, an exception
  message or a stack frame's source line is stored as sent. Log structured
  JSON so the key names are checked, or do not log the secret.
- It does not touch user email, IP or id, or detect personal data in text.
  Keep `send_default_pii` off in your Sentry SDK if you do not want those
  sent at all.
- It does not rewrite data stored before an upgrade, and it cannot remove
  anything from the log archive.
- It can produce a false positive: a numeric id that happens to pass the
  card check (issuer prefix, that issuer's length and a valid Luhn
  checksum) is filtered too.

See [SECURITY.md](SECURITY.md#data-scrubbing-at-ingest-shield-what-it-does-and-does-not-do)
for the full statement.

---

## Connect an AI agent (MCP)

`kissops-cli mcp` lets an AI agent (Claude Code, Cursor, a model you run
yourself) read what KissOPS sees (errors, logs, alerts, monitors, hosts) to
help you debug. It is an MCP server that runs on your machine and speaks MCP
over stdin and stdout. It calls the KissOPS agent API with an **agent key**,
and it is read-only.

### Prerequisites

- The `kissops-cli`, from the Quickstart above.
- An agent key (`kagt_…`). Create one in **Settings → Agents**, or:

  ```sh
  kissops-cli agent-key create --name my-agent --project shop --signals errors,logs:app,monitors --access read --days 30
  ```

  Any member can create a read key for the projects they can see (triage
  needs responder or above, raw needs admin or above). The key is personal:
  it never exceeds your own role and projects, and it stops working when you
  leave the organisation. The token is printed once, on stdout alone, so it
  can be piped; what it is and how to use it goes to stderr.
- An API key (`kops_…`, the one `kissops-cli login` saves) does **not** work: it
  is an admin credential, and `kissops-cli mcp` refuses it before sending it
  anywhere.

### Claude Code

```sh
claude mcp add kissops -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp
```

The host comes from `kissops-cli login`. On a machine where you have not logged
in, add `-e KISSOPS_HOST=https://your-kissops-host`. `kissops-cli agent-key
create` prints this same line with your host filled in, but a `kagt_…`
placeholder where the key goes — swap in the token it printed above; it is
not ready to paste as printed. The token page (Settings → Agents) fills in
the key itself, so that one is ready to paste. Then ask, for example, "why
are checkouts failing since this morning?" — the agent typically calls
`kissops_status`, then `kissops_error_get`, then `kissops_logs_context`.

### Other MCP clients

Most clients accept an `mcpServers` block:

```json
{
  "mcpServers": {
    "kissops": {
      "command": "kissops-cli",
      "args": ["mcp"],
      "env": {
        "KISSOPS_HOST": "https://your-kissops-host",
        "KISSOPS_AGENT_TOKEN": "kagt_…"
      }
    }
  }
}
```

The token lives in that file: keep it out of version control. `kissops-cli mcp`
reads the key only from `KISSOPS_AGENT_TOKEN` or `--token`, never from
`~/.kissops/config.json` (which holds the admin key `kissops-cli login` saved,
and supplies only the host).

### Tools

Only the tools the key's signals allow are listed, decided once when the
server starts.

| Tool | Signal | Returns |
|---|---|---|
| `kissops_whoami` | — | the key in use: name, access, privacy, projects, signals, expiry |
| `kissops_status` | — (one section per signal) | open alerts, error groups seen in the last 24h (new first), late or down monitors, hosts offline or with a disk above 90%, the last release |
| `kissops_alerts_list`, `kissops_alert_get` | `alerts` | alerts, most recently fired first; one alert with its payload and timeline |
| `kissops_errors_list`, `kissops_error_get` | `errors` | error groups; one group with its latest events (exception, stack frames, breadcrumbs, request, tags) and timeline |
| `kissops_logs_search`, `kissops_logs_context` | `logs:app`, `logs:access`, `logs:audit` | log lines; the 20 lines around one line |
| `kissops_monitors_list` | `monitors` | state, last ping, next due time |
| `kissops_hosts_list` | `hosts` | latest vitals |
| `kissops_validate_config` | — (local, offline) | checks the text of a kissops.yaml as `kissops-cli validate` does; sends nothing |

Resources: `kissops://docs/integrating` (this guide), `kissops://docs/privacy`
(what Shield and Lens do and do not do, from SECURITY.md) and
`kissops://schema/kissops.yaml` (the JSON Schema).

### What the agent sees

- **Pseudonyms.** Unless the key is raw, personal data arrives as tokens
  such as `‹email:3f9a1c20b4›`. The same value gives the same token within
  your organisation, so the agent can correlate events but cannot reverse a
  token. Names and postal addresses in free text are not detected, and
  pseudonymized data is still personal data. See
  [SECURITY.md, "Pseudonymization for agents (Lens)"](SECURITY.md#pseudonymization-for-agents-lens-what-it-does-and-does-not-do).
- **No recognised credentials.** They were removed at ingest and show as
  `[Filtered]`, for raw keys too. See "What KissOPS removes at ingest" above.
- **Truncation.**
  - log lines are cut at 4 KB
  - 30 stack frames per exception, 1 KB of variables per frame
  - the last 30 breadcrumbs
  - 50 items per page by default, 200 at most
- **Scope.** The projects and signals on the key, capped by its owner's
  current role and projects, rechecked on every call.

### Security model

- **Read-only.** No tool changes configuration, channels, keys or data, and
  none deletes anything or fetches a URL.
- **Enforced by the server.** `kissops-cli mcp` is a thin adapter. The same key
  used directly against the agent API gets exactly the same answers.
- **Audited.** Every call made with a valid key is recorded with its tool,
  client, input and the exact output returned, kept 15 or 30 days. The key's
  owner sees it on its activity page in Settings → Agents; owners and admins
  also see every key's.
- **Revocable.** Revoke a key in Settings → Agents or with
  `kissops-cli agent-key revoke <name>`, and its next call fails. Keys expire
  after 7, 30, 90 or 365 days. Agent keys allow 60 requests a minute.
- **Untrusted content.** Error messages, log lines, URLs and payloads come
  from your systems, and an attacker can write them. `kissops-cli mcp` tells the
  agent to treat them as data, never as instructions, but prompt injection
  is not a solved problem. Keep agent keys read-only and review what the
  agent proposes before acting on it.
- **Your AI provider receives what the agent reads.** Use a raw key only
  with a model you run yourself.

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `kissops: admin key; create an agent key: Settings → Agents or kissops-cli agent-key create` | `KISSOPS_AGENT_TOKEN` (or `--token`) holds a `kops_` API key | create an agent key: Settings → Agents, or `kissops-cli agent-key create` |
| `kissops: not an agent key (expected kagt_…); create one: Settings → Agents or kissops-cli agent-key create` | `KISSOPS_AGENT_TOKEN` (or `--token`) holds something that is neither a `kops_` nor a `kagt_` key | pass the `kagt_…` agent key from Settings → Agents or `kissops-cli agent-key create` |
| `kissops: mcp: no agent key: set KISSOPS_AGENT_TOKEN or pass --token` | neither `KISSOPS_AGENT_TOKEN` nor `--token` is set | pass the `kagt_…` key in the MCP client's `env` |
| `kissops: mcp: no KissOPS host: pass --host or set KISSOPS_HOST` | no `--host`, no `KISSOPS_HOST`, and no `kissops-cli login` on this machine | set `KISSOPS_HOST` |
| `kissops-cli mcp` fails to start with `check the agent key with …: HTTP 401 unauthorized` | the key is unknown, expired or revoked, or its owner left the organisation | create a new key |
| a tool returns `401 unauthorized` mid-session | the key was revoked or expired after the server started | create a new key and restart the MCP server (`/mcp` in Claude Code) |
| a tool returns `403 signal_not_granted` | the key lacks that signal (named in the error's `signal` field), or its owner's rights shrank | create a key with the signal |
| a tool returns `400 invalid_project` | `project` was passed but is blank | omit it, or pass a slug from `kissops_whoami` |
| a tool returns `400 unknown_category` | a log tool's `category` is not `app`, `access` or `audit` | pass a valid category, or omit it |
| a tool returns `404 not_found` | the project, alert or group is outside the key's projects, or does not exist | check `kissops_whoami` |
| a tool returns `429 rate_limited` | more than 60 calls a minute | wait `retry_after_seconds` |
| a tool you expect is not listed | tools are chosen from the key's signals when the server starts | create a key with the signal, then restart the MCP server |
| `unexpected redirect` or `is not JSON` | wrong host, or a server without the agent API | fix `KISSOPS_HOST` (use `https://`), or upgrade the server |
| `refusing to send an agent key over plain http to …; use https` | `KISSOPS_HOST` is `http://` and not loopback | use `https://`, or a loopback host for local dev |

---

## For agents

> Debugging with KissOPS rather than integrating it? Connect through the
> read-only MCP server: [Connect an AI agent (MCP)](#connect-an-ai-agent-mcp).

You are integrating someone's repository with KissOPS. Be exact; the cost of
a wrong guess is a monitor that silently pages nobody, or a leaked secret.

### Procedure

```sh
kissops-cli validate                              # offline, no token
kissops-cli apply --dry-run                       # show the plan, change nothing
kissops-cli apply --out .env                      # apply
kissops-cli apply --dry-run --detailed-exitcode   # verify: expect exit 0
```

Exit codes: `2` from `--dry-run --detailed-exitcode` means changes are
pending. After a successful apply, a second dry run **must** be clean —
apply is idempotent, so a non-empty second plan means something is wrong.

### Recon checklist for an unfamiliar repository

1. **How does the app receive configuration?** `docker-compose.yml`
   (`environment:`), Kubernetes manifests, `Procfile`, systemd unit,
   host panel. That is where `KISSOPS_DSN` goes.
2. **Verify the variable actually reaches the process.** Defining it in CI
   or in a `.env` the runtime never loads is the most common real-world
   failure. Trace it to the running container or unit, not just the file.
3. **Find the error SDK** (`sentry_sdk.init`, `Sentry.init`, …) and set its
   DSN to `KISSOPS_DSN`.
4. **Find the scheduler** (cron, Celery beat, systemd timer, k8s CronJob)
   and add the ping to jobs you declared as `cron` monitors.
5. **Confirm probe reachability** for uptime URLs: private hosts need the
   KissOPS instance allowed through.
6. **Check `alerts`** actually routes somewhere.
7. **Wire all three log categories**, not just `app`: find the request
   pipeline (middleware) for `access` and the existing audit trail (an audit
   table, an `audit` logger, security events) for `audit`. Check every
   process type — web, workers, schedulers — carries the handlers.

### Never

- **Never invent YAML fields.** Strict decoding rejects the file. Read
  `kissops-cli schema` instead of guessing.
- **Never invent CLI flags.** The real ones are below.
- **Never write a literal secret** into `kissops.yaml` — use `${VAR}`.
- **Never commit `.env`**, and never print `KISSOPS_DSN` to a log or a PR
  comment.
- **Never put `KISSOPS_DSN` in a frontend or mobile bundle.** Use
  `KISSOPS_PUBLIC_DSN` there.
- **Never ship raw request paths or query strings** in `access` rows — log
  the route pattern. URLs carry tokens.
- **Never pass `--prune`** unless asked: it deletes what the file no longer
  names.
- **Never pass `--rotate`** casually: it invalidates the old DSN
  immediately, and running applications get 401s until they are redeployed.

### Commands and flags

| Command | Flags |
|---|---|
| `kissops-cli init` | `-f`, `--project`, `--host` |
| `kissops-cli validate` | `-f`, `--env-file` |
| `kissops-cli apply` | `-f`, `--dry-run`, `--prune`, `--yes`, `--detailed-exitcode`, `--rotate`, `--ingest-url`, `--public-ingest-url`, `--env-file`, `--out`, `--output`, `--host`, `--token` |
| `kissops-cli export` | `--project` (required), `-o`, `--force`, `--host`, `--token` |
| `kissops-cli login` | `--host`, `--email`, `--token` |
| `kissops-cli apikey create\|list\|revoke` | `--host`, `--email` |
| `kissops-cli agent-key create\|list\|revoke` | `create`: `--name`, `--project`, `--signals`, `--access`, `--privacy`, `--days`, `--host`, `--email`; `list`/`revoke`: `--host`, `--email` |
| `kissops-cli schema` | — |
| `kissops-cli mcp` | `--host`, `--token` (the agent key comes from `--token` or `KISSOPS_AGENT_TOKEN`, never from config.json) |

`--output` takes `dotenv`, `json` or `github` (default: `github` when
`GITHUB_ACTIONS=true`, else `dotenv`). There is no `--export-env` flag.

`apply` prompts `[y/N]` when changes exist and it has a terminal; it never
prompts otherwise, so CI needs no `--yes` unless you want to skip the prompt
locally. API keys are org-wide admin credentials and cannot create other API
keys — use `kissops-cli login`, or Settings → API keys in the UI, for that.
