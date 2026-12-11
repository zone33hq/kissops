#!/usr/bin/env python3
"""Add cron + uptime monitors and backfill their ping history."""
import json, random, urllib.request, urllib.error, datetime as dt, sys
BASE = "http://localhost:8080"
random.seed(7)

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
        return e.code, e.read()[:300]

st, out = call("POST", "/api/v1/auth/login",
               {"email": "admin@example.com", "password": "kissops-dev-2026"})
cookie = out["signed_cookie"]
st, out = call("GET", "/api/v1/projects", cookie=cookie)
proj = {p["slug"]: p["id"] for p in out["projects"]}

MONITORS = [
    ("acme-shop", "nightly-db-dump",   "cron",   86400, 3600, None,  "healthy"),
    ("acme-shop", "hourly-stock-sync", "cron",    3600,  600, None,  "healthy"),
    ("acme-shop", "weekly-invoices",   "cron",  604800, 7200, None,  "late"),
    ("acme-shop", "storefront",        "uptime",   300,   60, "https://shop.example.com/healthz", "healthy"),
    ("acme-api",  "api-healthz",       "uptime",   300,   60, "https://api.example.com/healthz",  "flapping"),
    ("acme-api",  "token-cleanup",     "cron",   86400, 3600, None,  "healthy"),
    ("bolt-logistics", "route-optimiser", "cron", 21600, 1800, None, "healthy"),
]

created = []
for slug, name, kind, every, grace, url, health in MONITORS:
    body = {"project_id": proj[slug], "name": name, "kind": kind,
            "expected_every_seconds": every, "grace_window_seconds": grace}
    if url:
        body.update({"url": url, "expected_status": 200, "timeout_seconds": 10, "method": "GET"})
    st, out = call("POST", "/api/v1/monitors", body, cookie=cookie)
    if st not in (200, 201):
        print(f"  {name}: {st} {out}"); continue
    mon = out.get("monitor", out)
    created.append((name, mon.get("token"), every, health))
    print(f"  created {name:18} {kind:6} health={health}")

# Backfill ping history by calling each monitor's public ping URL. A "late"
# monitor simply stops early, which is what makes it late.
now = dt.datetime.now(dt.timezone.utc)
for name, token, every, health in created:
    if not token:
        continue
    n = 0
    ticks = min(48, max(6, int(3 * 86400 / every)))
    for i in range(ticks, 0, -1):
        if health == "late" and i < 3:
            break                      # stopped reporting: goes overdue
        status = "fail" if (health == "flapping" and i % 7 == 0) else "ok"
        st, _ = call("GET", f"/ping/{token}" + ("?status=fail" if status == "fail" else ""))
        if st in (200, 202, 204):
            n += 1
    print(f"  pinged  {name:18} {n} times")
