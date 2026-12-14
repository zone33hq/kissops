# KissOPS

[![CI](https://github.com/zone33hq/kissops/actions/workflows/ci.yml/badge.svg)](https://github.com/zone33hq/kissops/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zone33hq/kissops)](https://github.com/zone33hq/kissops/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](./LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/zone33hq/kissops.svg)](https://pkg.go.dev/github.com/zone33hq/kissops)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/zone33hq/kissops/badge)](https://scorecard.dev/viewer/?uri=github.com/zone33hq/kissops)

Errors, logs, uptime, cron heartbeats, host vitals, backups and on-call for
small teams. One Go binary, one SQLite file.

- **One binary, one file.** No Redis, no Kafka, no queue, no sidecar in the default SQLite setup. SQLite
  by default; Postgres when you want database-enforced tenant isolation or
  more volume than one file holds.
- **Sentry-SDK compatible.** Point the `sentry-sdk`, `@sentry/node`,
  `@sentry/browser` or `sentry-go` you already ship at a KissOPS DSN (browsers
  get the project's public `pub_…` DSN). Point it back and nothing else
  changed.
- **One page per project, not one tool per signal.** Errors, logs, uptime,
  cron, backups, host vitals and alerts land on the same project, with one
  escalation model, a rotation and a public status page.
- **AGPL-3.0, no paid edition, no phone-home.** Every feature is in this
  repository. No telemetry, no usage reporting, no licence key or check.

Made by [Zone33](https://zone33.fr), a small software studio in France, and
used in production for its own products. Product site:
[kissops.io](https://kissops.io).

## Quickstart

### Docker

```sh
docker run -d --name kissops -p 8080:8080 -v kissops-data:/data \
  -e COOKIE_SECRET="$(openssl rand -hex 32)" \
  -e INIT_ADMIN_EMAIL=you@example.com \
  -e INIT_ADMIN_PASSWORD=pick-12-chars-or-more \
  -e BASE_URL=http://localhost:8080 \
  -e SQLITE_PATH=/data/kissops.db \
  ghcr.io/zone33hq/kissops:latest
```

Open http://localhost:8080 and sign in with the address and password above.

Images are published to `ghcr.io/zone33hq/kissops` by the release workflow
on each version tag (`latest`, `0.1`, `0.1.0`, …). They are `linux/amd64`
only; on another platform, use the source path below or
`docker build -t kissops .` in a checkout.

### From source

Needs Go 1.26 or later (the `go` line of `go.mod`). No cgo, no system
libraries.

```sh
git clone https://github.com/zone33hq/kissops && cd kissops
make build
COOKIE_SECRET="$(openssl rand -hex 32)" \
INIT_ADMIN_EMAIL=you@example.com INIT_ADMIN_PASSWORD=pick-12-chars-or-more \
./bin/kissops
```

The database is `./data/kissops.db` unless `SQLITE_PATH` says otherwise. It
listens on `:8080`; set `HTTP_ADDR` (and `BASE_URL`) to change it.
Templates and static assets are embedded: the binary is the deployment.

## Send a first error

A fresh install has a **Default** project. Its page prints the DSN, a
ready-to-paste snippet per signal and a "send test event" button.

With the Sentry SDK you already use:

```python
import sentry_sdk
sentry_sdk.init(dsn="http://<token>@localhost:8080/1")  # the DSN from the project page
1 / 0
```

Or with nothing but curl, using the token from that DSN:

```sh
curl -X POST "http://localhost:8080/api/1/store/" \
  -H "X-Sentry-Auth: Sentry sentry_key=<token>, sentry_version=7" \
  -H "Content-Type: application/json" \
  -d '{"level":"error","exception":{"values":[{"type":"RuntimeError","value":"hello from curl"}]}}'
```

The error group appears on the Errors page within a few seconds.

Logs, cron heartbeats, deploy markers, host vitals and backup
reports each have their own ingest path, all authenticated by the same DSN.
To declare monitors, backups and alert routing in a committed `kissops.yaml`
and hand your application a single secret, see
[INTEGRATING.md](./INTEGRATING.md).

## How it compares

Every tool below is good at what it does; most go deeper than KissOPS in
their own area. KissOPS trades depth for having the signals a small team
needs in one process it can run itself. This table reflects our
understanding as of December 2026; corrections are welcome as issues.

| | Covers | Self-hosted footprint | Licence | Where it goes further than KissOPS |
|---|---|---|---|---|
| **KissOPS** | Sentry-compatible errors, logs, uptime/TCP/DNS/heartbeat monitors, host vitals, backup monitoring, escalation and on-call, status pages | one Go binary + SQLite (or Postgres) | AGPL-3.0 | — |
| **Sentry** | errors, tracing, profiling, session replay, logs, crons, uptime | many services (Postgres, ClickHouse, Kafka, Redis, …) | FSL-1.1-Apache-2.0 (each release becomes Apache-2.0 after two years) | depth of error tooling, tracing and APM, source maps, replay |
| **GlitchTip** | Sentry-compatible errors, basic performance, uptime monitoring, logs | Django app + Postgres (Valkey optional) | MIT | UI and SDK behaviour close to Sentry's |
| **Uptime Kuma** | uptime monitors of many kinds, status pages, notifications | Node.js app + SQLite or MariaDB (embedded or external) | MIT | far more monitor types and notification integrations |
| **Healthchecks** | cron and heartbeat monitoring | Django app + Postgres or MySQL; also hosted | BSD-3-Clause | cron-expression schedules, start/fail signals, many integrations |
| **Grafana stack** (Grafana, Prometheus, Loki, Alertmanager, …) | metrics, logs, traces, dashboards, alerting (on-call only in Grafana Cloud) | several services | AGPL-3.0 / Apache-2.0 depending on component | arbitrary metrics, query languages, dashboards, scale |
| **Better Stack** | uptime, logs, errors, on-call, status pages | hosted only | proprietary | nothing to operate, checks from several regions, phone-call alerts |

If you already run one of these and it works for you, keep it.

## What it deliberately does not do

This list is short on purpose.

- **No configurable error fingerprinting.** Grouping is a SHA-256 of one
  canonical normalizer. Per-project fingerprint rules are how error tracking
  becomes a second job, and the design refuses them.
- **No multi-layer rotation calendars.** There is a rotation and a "Take the
  pager" button. For a small team, that is usually enough.
- **No distributed tracing, no APM, no profiler.** Endpoint latency and error
  rates, yes. A flame graph, no.
- **No plugin marketplace, no query language, no dashboard builder.** The pages
  are the pages.
- **No multi-region probes.** Checks run from the KissOPS server.

If you need those things, you need a bigger tool, and that is a reasonable
thing to need. If you think one of these refusals is wrong, open an issue and
argue it: see [CONTRIBUTING.md](./CONTRIBUTING.md#things-that-will-be-turned-down).

## Notification channels and monitor kinds

Both lists are generated from the registries in `internal/alerting/notifiers`
and `internal/probes`, the same source the app's forms read. A preset is one
JSON file and a monitor kind one Go file: adding one is a contribution, see
[CONTRIBUTING.md](./CONTRIBUTING.md).

<!-- generated by: go run ./tools/docs-lists (channels) -->
- Email
- SMS
- Voice call
- Slack: Paste an Incoming Webhook URL.
- Discord: Paste a channel webhook URL.
- Microsoft Teams: Paste an Incoming Webhook connector URL.
- Telegram: Bot token and chat id.
- ntfy: Self-hosted or ntfy.sh topic push.
- Gotify: Self-hosted push notifications.
- Pushover: Push notifications to phone and desktop.
- Mattermost: Paste an Incoming Webhook URL.
- Rocket.Chat: Paste an Incoming Webhook URL.
- Matrix: Bot-posted message to a Matrix room.
- Custom webhook

<!-- generated by: go run ./tools/docs-lists (monitor kinds) -->
- DNS record: record, type, expect, resolver
- TCP port: host
- HTTP: url, method, expected_status, timeout_seconds, body_contains
- Heartbeat (cron)

SMS goes through OVH and voice calls through 46elks, with your own accounts.

## Production

**Docker Compose with TLS.** KissOPS and Caddy, which obtains and renews a
Let's Encrypt certificate:

```sh
git clone https://github.com/zone33hq/kissops && cd kissops
cp .env.example .env
$EDITOR .env          # DOMAIN, BASE_URL, the two admin values, COOKIE_SECRET, ACME_EMAIL
mkdir -p backups && sudo chown 65532:65532 backups
docker compose up -d
```

Point `DOMAIN`'s DNS record at the host first; Caddy needs it to obtain the
certificate. The compose file builds the image from the checkout. The app
runs as the non-root UID 65532, which is why the `backups` bind mount is
handed to it.

**Postgres.** SQLite is the right answer for one team. Postgres is there when
you want tenant isolation enforced by the database (row-level security, with
an application role that cannot bypass it) or more events than one file
comfortably holds; event tables are partitioned by day, so expiry is a
`DROP TABLE`. Same binary, same features:

```sh
cp .env.example .env   # set PG_PASSWORD and PG_APP_PASSWORD too
docker compose -f docker-compose.pg.yml up -d
```

`docker-compose.pg.yml` tunes Postgres for a 16 vCPU / 64 GB machine
(`shared_buffers=4GB` and friends): lower those settings before running it on
a small VM.

**Backups.** Both setups back themselves up daily into `./backups` and can
page you when a backup is late or shrinks. Copy that directory off the
machine.

Backups and restore, running behind your own reverse proxy, the log archive
to an S3-compatible bucket, hosts with no route to the internet, desktop
popups and support bundles are covered in
[docs/operations.md](./docs/operations.md).

### How big does it get

From the studio's demo instance, after four months of continuous synthetic
traffic on SQLite:

| | |
|---|---|
| Database at equilibrium | 3.45 GB, stable once retention closed the loop |
| Error events | ~11,000/day, 14-day retention |
| Log lines | ~64,000/day |
| Page render | 50–150 ms, warm |

Retention is set per surface in Settings; shortening a window is how you
trade disk for history.

## Status

Pre-1.0. KissOPS runs in production for the studio's own products and is
used daily, but:

- The database schema can change between minor versions. Upgrades apply the
  migrations on start; read the [changelog](./CHANGELOG.md) and take a backup
  before upgrading.
- Configuration and API details can still change before 1.0. Breaking changes
  are listed in the changelog.
- Security fixes go to the latest minor version only. See
  [SECURITY.md](./SECURITY.md).

## Documentation

- [INTEGRATING.md](./INTEGRATING.md): wire an application to KissOPS: one file, one secret, with or without CI, and AI agents over MCP
- [FEATURES.md](./FEATURES.md): everything in the box, page by page
- [docs/operations.md](./docs/operations.md): backups, reverse proxies, archive, outbound proxy, support bundles
- [docs/audit.md](./docs/audit.md): `make audit`, the code audit anyone can run
- [docs/roadmap.md](./docs/roadmap.md): what is not there yet
- [SECURITY.md](./SECURITY.md): reporting vulnerabilities, credentials, data scrubbing and pseudonymization
- [CHANGELOG.md](./CHANGELOG.md)

## Contributing

Bug reports are welcome and often worth more than a patch. Pull requests need
a DCO sign-off (`git commit -s`); [CONTRIBUTING.md](./CONTRIBUTING.md) explains
the inbound licence and what will be turned down, and
[AGENTS.md](./AGENTS.md) the layout, commands and conventions, for people and
coding agents alike.

## Licence

[AGPL-3.0-only](./LICENSE). Copyright 2026 Zone33 Technologies SASU.
Every feature is in this repository; what Zone33 sells is hosting, support
and a commercial licence for organisations that cannot use the AGPL. See
[LICENSING.md](./LICENSING.md).

## Trademark

The code is free; the name is not. You can say your product works with
KissOPS, and run your own copy under that name; a fork or a hosted service
needs its own name. See [TRADEMARK.md](./TRADEMARK.md).
