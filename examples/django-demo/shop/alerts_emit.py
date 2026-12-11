"""Posts alerts to KissOPS /v1/alerts directly from the Django demo views,
authenticated with the KISSOPS_DSN ingest token (routed to the project's own
escalation policy — no separate routing key needed). Safe no-op when
KISSOPS_DSN is unset or malformed.
"""
from __future__ import annotations

import json
from urllib import request as urlrequest

from . import kissops_dsn


def emit_alert(*, dedup_key: str, title: str, severity: str = "error", summary: str = "", **payload) -> None:
    base, token = kissops_dsn.from_env()
    if not base or not token:
        return
    body = json.dumps({
        "dedup_key": dedup_key,
        "title": title,
        "severity": severity,
        "summary": summary,
        "payload": payload,
    }).encode("utf-8")
    req = urlrequest.Request(
        f"{base}/v1/alerts",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        urlrequest.urlopen(req, timeout=3).read()
    except Exception:
        pass
