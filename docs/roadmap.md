# Roadmap

Things that are not in KissOPS yet and that we intend to add. There are no
dates: this is a small team and the order changes with what users run into.
An issue saying "I need this, here is my case" moves an item up.

What KissOPS will not do on purpose is a different list: see the
[README](../README.md#what-it-deliberately-does-not-do).

## Monitoring

- Per-monitor pause, and uptime badges.
- Healthchecks.io-style `/start` and `/fail` ping URLs, so a job's duration
  and explicit failure are recorded without query parameters.
- Host alert triggers for disk space, RAID, ZFS and pending security
  updates (the agent already reports all four; only `host offline` alerts
  today).
- Container log shipping from the agent.

## Alerting and communication

- An Apprise notification preset.
- Incident posts on status pages.
- The weekly digest sent by email (it is a page today).
- Web push notifications.

## Access and integration

- TOTP two-factor authentication.
- OIDC login.
- Prometheus metrics export.

## Contributing an item

Notification presets and monitor kinds are designed to be contributed: see
[CONTRIBUTING.md](../CONTRIBUTING.md). For anything else on this list, open
an issue first so the design can be agreed before the code.
