# Changelog

All notable changes to KissOPS are listed here. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0, a minor version may
change the database schema (migrations run on start) and configuration.
Breaking changes are called out in each entry.

## [Unreleased]

### Added

- `/robots.txt` answers `Disallow: /`, without a session: search engines
  stop crawling an instance, and a status page's capability URL cannot end
  up in a search index.

## [0.1.0] - 2026-12-14

First public release. KissOPS has run in production for its authors before
this; this entry summarises what ships rather than that history.

### Errors

- Sentry-SDK compatible ingest on `/api/{id}/store/` and
  `/api/{id}/envelope/`, gzip and brotli bodies, `X-Sentry-Auth` header or
  `?sentry_key=`. An undecodable encoding is refused with `415`.
- Grouping by SHA-256 of one canonical normalizer. Not configurable.
- Group states (open, resolved, muted, snoozed), regressions, NEW and
  RESURFACED badges, assignment, issue links, per-group alert threshold, group
  timeline.
- Public DSN (`pub_…`) for browsers: error events only, 120 a minute, optional
  origin allowlist, 1 MiB bodies. Browser frames group by bundle path with
  content hashes collapsed.
- Endpoint performance from SDK transactions: hits, latency, error rate,
  week-over-week regressions.

### Logs

- `POST /v1/logs/{app|access|audit}`, live tail, history search, context
  around a line, static-asset drop for access logs, per-category retention.
- Optional hourly archive of logs to an S3-compatible bucket (gzip JSON Lines,
  SHA-256 chained), searchable from the Logs page.

### Uptime and cron

- Monitor kinds: HTTP (status, timeout, body assertion, TLS expiry), TCP,
  DNS, and heartbeat (`/ping/{token}` or `/v1/ping/{name}` with the DSN).
- Availability, latency percentiles and SLO error budget per monitor over a
  window (`GET /api/v1/monitors/{id}/sla`). Probes during a project snooze
  are excluded and counted.
- Probes identify themselves as `User-Agent: KissOPS-Uptime/1.0`.

### Hosts and backups

- `kissops-agent`: CPU, memory, swap, disk, inodes, load, network, Docker
  containers, MD RAID, ZFS, inventory and pending updates. Static binary,
  hardened systemd unit, checksum-verified installer served by the server.
- Host offline alert; a VM redeployed under the same hostname replaces its
  predecessor instead of paging. Set `KISSOPS_AGENT_ID` on fleets whose
  hostnames change per deploy, and never bake
  `/var/lib/kissops-agent/agent_id` into an image.
- Backup monitoring: hash-chained reports, schedules, shrunk-backup
  detection, printable compliance report.

### Alerting and on-call

- One alert list for every signal, with dedup, auto-resolve, ack, assign,
  comments and a timeline. External alerts via `POST /v1/alerts` and routing
  keys.
- Escalation policies with stages, delays, severities and "on call for
  rotation X" targets.
- Rotations (daily or weekly, IANA timezone) and "Take the pager".
- Channels: email, SMS (OVH), voice (46elks), and webhook presets for Slack,
  Discord, Teams, Telegram, ntfy, Gotify, Pushover, Mattermost, Rocket.Chat
  and Matrix, plus a custom webhook.
- Deploy markers (`POST /v1/deploys`) with an optional notification snooze of
  up to 30 minutes.
- Desktop popups in the browser, per browser, `off`, `mine` or `all`.

### Status pages and warroom

- One public status page per project at a capability URL, components driven
  by monitors or set by hand, 90-day history, JSON and Atom feeds.
- Warroom page per project and across projects: seven status cards, a 24-hour
  timeline, on-call and snooze. Weekly digest page.

### API, CLI and MCP

- JSON API under `/api/v1`, session cookie or `kops_` API key.
- `kissops-cli`: `init`, `validate`, `schema`, `apply` (monitoring as code
  from `kissops.yaml`, with `--dry-run`, `--prune` and drift detection),
  `export`, `login`, `apikey`, `agent-key`, `mcp`. Served by the server under
  `/dl/` for Linux and macOS, amd64 and arm64.
- `kissops-cli mcp`: a read-only MCP server for AI agents, authenticated by
  an agent key (`kagt_…`), never an API key. Every call is audited; personal
  data is pseudonymized by default (Lens).
- One secret per application, `KISSOPS_DSN`, for errors, logs, pings,
  backups, alerts, deploys and the agent.

### Security and privacy

- Roles: owner, admin, responder, viewer; every mutating route declares its
  minimum role and the server refuses to boot otherwise. Per-project member
  scope.
- Credentials scrubbed at ingest (Shield): see SECURITY.md.
- Outbound connections checked against link-local and cloud-metadata
  addresses (`KISSOPS_OUTBOUND_ALLOW_PRIVATE` for private ranges).
  `HTTP_PROXY`/`HTTPS_PROXY` are ignored; name a proxy with
  `KISSOPS_OUTBOUND_PROXY`.
- A server DSN presented by a browser is refused, recorded and raised as an
  alert until the token is rotated.
- Login throttling (10 attempts per address, 100 per client IP, per 15
  minutes); set `KISSOPS_TRUSTED_PROXIES` behind a reverse proxy.

### Operations

- One static Go binary, SQLite by default, Postgres optional (row-level
  security with a non-owning application role, day-partitioned event tables).
- Daily self-backup (`VACUUM INTO` on SQLite, a `pg_dump` service on
  Postgres) that can be reported to backup monitoring with
  `KISSOPS_SELF_DSN`.
- Docker Compose files with Caddy for TLS; image `ghcr.io/zone33hq/kissops`
  (`linux/amd64`, non-root UID 65532) published on version tags.
- Per-DSN ingest rate fuse (`KISSOPS_INGEST_RATE_PER_MINUTE`, default 6000;
  `429` beyond it) against a crash loop filling the disk.
- Support bundle and offline diagnosis (`kissops support-bundle --check`),
  Instance health page, usage page, opt-in debug bar.
- `make audit`: vulnerability, security lint, dependency, licence, secret
  and invariant checks (docs/audit.md).

### Notes for a first install

- `COOKIE_SECRET` must be at least 32 bytes and `BASE_URL` a bare origin
  (`https://ops.example.com`, no path): the server refuses to start
  otherwise.
- The default SQLite file is `./data/kissops.db` (the directory is created
  if missing); set `SQLITE_PATH` to move it.
- The image runs as UID 65532. Named volumes get the right owner; a bind
  mount (`./backups` in the compose files, or `/data`) must be
  `chown 65532:65532` on the host. A volume first written by an earlier
  image that ran as root keeps root-owned files: fix it once with
  `docker run --rm -v <volume>:/data alpine chown -R 65532:65532 /data`.
- A self-hosted install runs one organisation.
