"""Runs cron-style pingers against KissOPS `/v1/ping/<name>`.

Configuration via environment variables:
  KISSOPS_DSN          <scheme>://<ingest-token>@<host>[<path-prefix>]/<dsn_id>
  PING_HEALTHY_NAME    monitor name for the pinger that stays green (default: django-healthy)
  PING_FLAKY_NAME      monitor name for the pinger that goes silent after N minutes (default: django-flaky)
  FLAKY_RUN_MINUTES    how long the flaky pinger runs before going silent (default: 5)
  PING_EVERY_SECONDS   cadence for both pingers (default: 60)

Both monitor names must already exist as cron monitors on the server (see
../kissops.yaml). Nothing runs if KISSOPS_DSN is unset or malformed — no
point spamming a server we can't reach.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from urllib.parse import urlsplit

import requests


def _dsn_base_and_token(dsn: str) -> tuple[str, str]:
    """KISSOPS_DSN = <scheme>://<ingest-token>@<host>[:port][/prefix]/<dsn_id>.
    Returns ("", "") if dsn is empty or missing a scheme, host or token.
    Never raises, and never echoes the raw DSN back — it carries the secret
    and this text can end up in a startup log line."""
    if not dsn:
        return "", ""
    try:
        parts = urlsplit(dsn)
        # .port raises ValueError lazily, on attribute access, for a
        # non-numeric port (urlsplit() itself never validates it) — so it
        # has to be read inside this try, not after it. .hostname and
        # .username are read here too, defensively, for the same reason.
        scheme = parts.scheme
        hostname = parts.hostname
        port = parts.port
        token = parts.username or ""
    except ValueError:
        return "", ""
    if not scheme or not hostname or not token:
        return "", ""
    netloc = hostname if port is None else f"{hostname}:{port}"
    base = f"{scheme}://{netloc}{parts.path.rsplit('/', 1)[0]}"
    return base, token


BASE, TOKEN = _dsn_base_and_token(os.environ.get("KISSOPS_DSN", ""))
HEALTHY_NAME = os.environ.get("PING_HEALTHY_NAME", "django-healthy").strip()
FLAKY_NAME = os.environ.get("PING_FLAKY_NAME", "django-flaky").strip()
FLAKY_MIN = int(os.environ.get("FLAKY_RUN_MINUTES", "5"))
EVERY = int(os.environ.get("PING_EVERY_SECONDS", "60"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s crons %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("crons")


def loop(name: str, monitor: str, deadline: float | None) -> None:
    while True:
        if deadline is not None and time.time() >= deadline:
            log.warning("%s stopping (deadline reached) — should start firing a 'cron missed' alert in KissOPS", name)
            return
        url = f"{BASE}/v1/ping/{monitor}"
        try:
            r = requests.post(url, auth=(TOKEN, ""), timeout=10)
            log.info("%s ping → %s", name, r.status_code)
        except requests.RequestException as e:
            log.warning("%s ping error: %s", name, e)
        time.sleep(EVERY)


def main() -> None:
    if not TOKEN:
        log.warning("KISSOPS_DSN not set (or malformed); nothing to do")
        return

    threads = []
    log.info("starting healthy pinger %r (every %ds, runs forever)", HEALTHY_NAME, EVERY)
    threads.append(threading.Thread(target=loop, args=("healthy", HEALTHY_NAME, None), daemon=True))

    deadline = time.time() + FLAKY_MIN * 60
    log.info("starting flaky pinger %r (every %ds, stops in %dmin)", FLAKY_NAME, EVERY, FLAKY_MIN)
    threads.append(threading.Thread(target=loop, args=("flaky", FLAKY_NAME, deadline), daemon=True))

    for t in threads:
        t.start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
