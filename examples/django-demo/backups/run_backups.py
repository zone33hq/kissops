"""Mock backup cron for the KissOPS Django demo.

Posts realistic-looking backup reports for two synthetic sources so the
KissOPS Backups page is interesting out of the box:

  django-postgres-nightly  — always-healthy pg_dump, every 4h (schedule
                             advertises 4h + 30 min grace so it stays OK).
  django-media-weekly      — flaky media-bucket sync, every 4h; ~60% of
                             cycles deliberately skipped so the source
                             flips OK ↔ LATE.

Cadence is 4h (not demo-compressed to minutes) on purpose: a report every
few minutes buried the Backups page in datapoints and flapped the LATE
badge often enough to flood the alert feed.

Mirrors `crons/run_pingers.py`: threading.Thread daemons + time.sleep loops,
stdout logging, no retries / no metrics. KISS.

Configuration via environment variables:
  KISSOPS_DSN                      <scheme>://<ingest-token>@<host>[<path-prefix>]/<dsn_id>
  BACKUP_HEALTHY_EVERY_SECONDS     default 14400 (4h post cadence)
  BACKUP_FLAKY_EVERY_SECONDS       default 14400 (4h post cadence)
  BACKUP_FLAKY_DROP_RATE           default 0.6 (fraction of cycles skipped)

Backup schedules (expected cadence + grace, for the OK/LATE badge) are no
longer registered by this container — they come from ../kissops.yaml,
applied once with `kissops-cli apply`.

If KISSOPS_DSN is empty or malformed the container logs a warning and exits
0 — the operator hasn't wired up their project yet, no point spamming.
"""
from __future__ import annotations

import logging
import os
import random
import sys
import threading
import time
from datetime import datetime, timezone
from hashlib import sha256
from typing import Optional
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

FOUR_HOURS = 4 * 60 * 60

HEALTHY_EVERY = int(os.environ.get("BACKUP_HEALTHY_EVERY_SECONDS", str(FOUR_HOURS)))
FLAKY_EVERY = int(os.environ.get("BACKUP_FLAKY_EVERY_SECONDS", str(FOUR_HOURS)))
FLAKY_DROP_RATE = float(os.environ.get("BACKUP_FLAKY_DROP_RATE", "0.6"))

HEALTHY_SOURCE = "django-postgres-nightly"
FLAKY_SOURCE = "django-media-weekly"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s backups %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("backups")


def healthy_body() -> tuple[str, int]:
    """Mimic a pg_dump completion summary. Returns (body, size_bytes)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # ±5% size variance so the Reports table doesn't look like a fake loop.
    size = int(142_600_000 * (0.95 + 0.10 * random.random()))
    digest = sha256(f"{now}-{size}".encode()).hexdigest()[:16]
    body = (
        f"pg_dump completed at {now}\n"
        f"database: shop_prod\n"
        f"tables: 47\n"
        f"rows: {random.randint(1_200_000, 1_400_000):,}\n"
        f"size: {size / 1_000_000:.1f} MB\n"
        f"sha256: {digest}...\n"
        f"duration: {random.randint(38, 72)}s\n"
    )
    return body, size


def flaky_body() -> tuple[str, int]:
    """JSON-format report — exercises the JSON-detection path in backup.go.
    Items count varies so the page's per-source preview looks live."""
    import json
    size = int(89_234_567 * (0.90 + 0.20 * random.random()))
    items = random.randint(2_300, 2_550)
    payload = {
        "source": FLAKY_SOURCE,
        "size_bytes": size,
        "items_uploaded": items,
        "manifest_sha": sha256(f"{items}".encode()).hexdigest()[:16],
        "bucket": "shop-media-prod",
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    return json.dumps(payload), size


def post_report(source: str, body: str, size_bytes: int, content_type: str) -> None:
    url = f"{BASE}/v1/backup/report"
    try:
        r = requests.post(
            url,
            data=body.encode(),
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "X-Source": source,
                "X-Size-Bytes": str(size_bytes),
                "Content-Type": content_type,
            },
            timeout=10,
        )
        log.info("%s report → %s (%d bytes payload)", source, r.status_code, size_bytes)
    except requests.RequestException as e:
        log.warning("%s report error: %s", source, e)


def loop_healthy() -> None:
    while True:
        body, size = healthy_body()
        post_report(HEALTHY_SOURCE, body, size, "text/plain")
        time.sleep(HEALTHY_EVERY)


def loop_flaky() -> None:
    """Skip ~FLAKY_DROP_RATE of cycles to make the source flap between OK
    and LATE — same pattern that makes the cron demo's django-flaky monitor
    interesting on the home grid."""
    while True:
        if random.random() < FLAKY_DROP_RATE:
            log.info("%s skipping cycle (simulated flake)", FLAKY_SOURCE)
        else:
            body, size = flaky_body()
            post_report(FLAKY_SOURCE, body, size, "application/json")
        time.sleep(FLAKY_EVERY)


def main() -> None:
    if not TOKEN:
        log.warning("KISSOPS_DSN not set (or malformed); nothing to do. "
                    "Run `kissops-cli apply` and put the DSN it prints in .env.")
        return

    log.info("spawning workers: healthy every %ds, flaky every %ds (drop=%.0f%%)",
             HEALTHY_EVERY, FLAKY_EVERY, FLAKY_DROP_RATE * 100)
    threading.Thread(target=loop_healthy, daemon=True).start()
    threading.Thread(target=loop_flaky, daemon=True).start()

    # Park the main thread so the container keeps the daemons alive.
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
