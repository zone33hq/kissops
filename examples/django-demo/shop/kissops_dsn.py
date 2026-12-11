"""Parses KISSOPS_DSN, the one secret every sink in this demo reads.

  KISSOPS_DSN = <scheme>://<ingest-token>@<host>[:port][/prefix]/<dsn_id>

The ingest token is the DSN's userinfo; the base URL is everything up to
(but not including) the DSN id, its last path segment. Shared by
logsink.py, access_middleware.py and alerts_emit.py so the three agree on
one parse.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit


def from_env(var: str = "KISSOPS_DSN") -> tuple[str, str]:
    """Returns (base_url, token) parsed from the named env var, or ("", "")
    if it is unset or malformed. Never raises and never echoes the raw DSN
    — callers already treat an empty base/token as "this sink is off", and
    the DSN carries the secret so it must not end up in a log line."""
    return parse(os.environ.get(var, ""))


def parse(dsn: str) -> tuple[str, str]:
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
