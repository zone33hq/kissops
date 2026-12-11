# KissOPS: guide for contributors and coding agents

KissOPS is self-hosted observability for small teams: Sentry-SDK compatible
error tracking, logs, uptime, cron and heartbeat monitoring, a host agent,
backup monitoring, alert routing, on-call, status pages and a warroom page.
It is one Go binary with server-rendered HTML (`html/template` and htmx, no JS
build step), on SQLite by default or Postgres.

Naming: **KissOPS** in prose, `kissops` in code, paths and identifiers.

Three binaries:

| Binary | Source | What it is |
|---|---|---|
| `kissops` | `cmd/kissops` | the server (HTTP, ingest, UI, workers) and its admin subcommands: `seed-demo`, `rename-user`, `set-password`, `create-apikey`, `rollup-pings`, `backup`, `support-bundle` |
| `kissops-cli` | `cmd/kissops-cli` | the remote client: `init`, `validate`, `apply`, `export`, `schema`, `login`, `apikey`, `agent-key`, `mcp` |
| `kissops-agent` | `cmd/agent` | the host agent: vitals, containers, RAID/ZFS, inventory |

The client verbs belong to `kissops-cli`, never to the server binary:
`TestNoOldNames` (`names_test.go`) fails when a file outside `CHANGELOG.md`
and the migrations writes the server binary's name followed by one of them.

## Build, test, lint

Go version: the `go` line of `go.mod`. No cgo; the SQLite driver is pure Go.

```sh
make build          # bin/kissops
make cli            # bin/kissops-cli
make agent          # bin/kissops-agent
make test           # go test -race ./...  (SQLite only, no Docker)
make test-pg        # the Postgres suite; starts Postgres in Docker (docker-compose.test.yml)
make lint           # golangci-lint run
make tailwind       # rebuild internal/web/static/tailwind.css after changing template classes
make e2e            # Playwright browser smoke tests (Node 20+)
make audit          # code audit, see docs/audit.md
go run ./tools/docs-lists          # print the channel and monitor-kind lists for README/FEATURES
go run ./tools/docs-lists --check  # fail if README.md or FEATURES.md is out of date
```

What has to stay green:

- `make test` passes as a whole on `main`. Run all of it, not one package.
- Touching `internal/storage`, `internal/app` or tenant scoping: run
  `make test-pg` too. It runs with `KISSOPS_RLS_STRICT=1`, so a tenant-path
  query without an org scope is an error, not an empty result.
- Template classes changed: `make tailwind`. `go test ./internal/web/` fails
  when the compiled CSS is stale.
- A preset or monitor kind added: `go run ./tools/docs-lists --check`.
- Notifier payloads, grouping hashes and the SDK corpus have golden files.
  `make test-golden-update` rewrites them after an intended change; read the
  diff before committing it.
- A bug fix comes with a test that failed before the fix, where one is
  possible.

## KISS guardrails

These are the project's thesis. A change that crosses one starts as an issue,
not a pull request.

- **No feature parity by default.** Not with Sentry, PagerDuty or Datadog.
  Propose the simplest variant that solves the real problem. Example: a
  "Take the pager" button rather than multi-layer rotation calendars.
- **Error grouping is a SHA-256 of the normalized payload.** One canonical
  normalizer (`internal/grouping`). No configurable fingerprinting, no
  per-project grouping rules.
- **One binary, no new daemons in the self-hosted path.** No Redis, no queue,
  no sidecar that the default install needs. Postgres stays optional.
- **Stdlib first, server-rendered HTML.** No SPA, no JS framework, no build
  step for the UI.
- **New UI surface or multi-package change: open an issue first.** Describe
  the paths you will touch, the data shape and a UX sketch, and wait for a
  maintainer to agree. Typo-class fixes and bug fixes with a test skip this.
- **UI changes come with a screenshot** in the pull request. Do not guess a
  layout: look at the page.

## Directory map

| Path | What lives there |
|---|---|
| `cmd/kissops`, `cmd/kissops-cli`, `cmd/agent` | the three binaries |
| `internal/app` | server bootstrap, routes (`server.go`), role table (`authz.go`), config, workers |
| `internal/web/handlers`, `internal/web/templates`, `internal/web/static` | HTTP handlers, HTML templates, embedded static assets |
| `internal/ingest` | Sentry store and envelope, logs, pings, backups, deploys, agent ingest |
| `internal/grouping` | the error normalizer and its SHA-256 |
| `internal/alerting` | evaluator, triggers, escalation, notifiers (`notifiers/presets/*.json`) |
| `internal/probes` | monitor kinds (HTTP, TCP, DNS, heartbeat) and the probe loop |
| `internal/storage` | backend selection; `sqlstore` (SQLite), `postgres`, `tenant` (org scoping) |
| `internal/domain` | data types shared by every package |
| `internal/auth` | sessions, passwords, API keys, roles |
| `internal/apply` | the engine behind `kissops-cli apply` and the `kissops.yaml` schema |
| `internal/mcpserver` | the read-only MCP server behind `kissops-cli mcp` |
| `internal/privacy` | Shield (scrubbing at ingest) and Lens (pseudonymization for agents) |
| `internal/netguard` | the destination check for every user-controlled outbound connection |
| `internal/archive` | hourly log archive to an S3-compatible bucket, and archive search |
| `internal/retention`, `internal/backup` | pruning, and the daily SQLite snapshot |
| `internal/support` | support bundle format and diagnosis rules |
| `internal/plan` | hosted-plan gates; a self-hosted install always gets everything (see LICENSING.md) |
| `internal/installer` | agent and CLI install scripts served under `/dl/` |
| `internal/apptest`, `internal/e2e` | in-process test fixture, and journey tests on both backends |
| `tools/` | contributor tools: `docs-lists`, `report` (`go run ./tools/<name>`) |
| `deploy/` | Caddyfile, agent systemd unit, Postgres backup script |
| `examples/` | a Django demo stack, and a GitHub Actions workflow for `kissops-cli apply` |
| `e2e/` | Playwright smoke tests |
| `docs/` | operations guide, audit, roadmap |

## Migrations

- SQL files live in `internal/storage/sqlstore/migrations/` (SQLite) and
  `internal/storage/postgres/migrations/` (Postgres), named `NNNN_name.sql`.
- Take the next free number (`ls` both directories) and use the **same number
  and name in both**. `TestMigrationParity` fails when they drift.
- A migration that only makes sense on Postgres (row-level security, say) is
  named `NNNN_pgonly_name.sql` and has no SQLite counterpart.
- Never edit a migration that has been released. Write a new one.
- A new table carrying `org_id` needs forced row-level security on Postgres;
  `make test-pg` checks it.

## Recipes

Adding a notification preset (one JSON file) or a monitor kind (one Go file
and one test) is described step by step in
[CONTRIBUTING.md](./CONTRIBUTING.md#add-a-notification-preset).

## Security-sensitive areas

- Every mutating route declares a minimum role in `internal/app/authz.go`; the
  server refuses to boot when one is missing. Every route either requires
  credentials or is on a written list of anonymous routes, each with its
  reason.
- A new outbound connection whose destination a user controls goes through
  `internal/netguard`. `TestAuditEgressInventory` lists every call site.
- Credentials and what each one may do are described in
  [SECURITY.md](./SECURITY.md). Do not rename its Shield and Lens headings:
  `docs.go` cuts the file at them.

## API notes

- The JSON API is under `/api/v1`, authenticated by a session cookie or a
  `kops_` API key as a bearer token. `kissops-cli` uses API keys.
- JSON login returns the session token in the response body, not in
  `Set-Cookie`.
- Ingest routes take the project's DSN token, never an API key.

## Commits

Sign off every commit (`git commit -s`, see CONTRIBUTING.md). Say why in the
message; the diff already says what.
