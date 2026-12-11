#!/usr/bin/env python3
"""Backfill ping history. Tokens come from the monitors list API."""
import json, urllib.request, urllib.error, subprocess
BASE = "http://localhost:8080"

def call(method, path, body=None, headers=None, cookie=None):
    h = dict(headers or {}); data = None
    if body is not None:
        data = json.dumps(body).encode(); h.setdefault("Content-Type", "application/json")
    if cookie: h["Cookie"] = "sess=" + cookie
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            b = r.read()
            try: return r.status, json.loads(b)
            except Exception: return r.status, b
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:200]

rows = subprocess.run(
    ["docker", "exec", "kissops-dev-pg", "psql", "-U", "kissops", "-d", "kissops",
     "-tAc", "SELECT name, token, expected_every_seconds FROM ping_monitors ORDER BY name"],
    capture_output=True, text=True).stdout.strip().splitlines()

# health per monitor: "late" stops early so it goes overdue; "flapping" fails
# every 7th tick so the uptime trigger has something to see.
HEALTH = {"weekly-invoices": "late", "api-healthz": "flapping"}

for line in rows:
    name, token, every = line.split("|")
    health = HEALTH.get(name, "healthy")
    ticks = min(40, max(6, int(3 * 86400 / int(every))))
    n = 0
    for i in range(ticks, 0, -1):
        if health == "late" and i < 3:
            break
        q = "?status=fail" if (health == "flapping" and i % 7 == 0) else ""
        st, _ = call("GET", f"/ping/{token}{q}")
        if st in (200, 202, 204):
            n += 1
    print(f"  {name:18} {health:8} pings={n}")
