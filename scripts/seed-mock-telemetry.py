#!/usr/bin/env python3
"""Feed KissOPS mock telemetry through the real ingest endpoints.

Everything here goes over HTTP exactly as a customer's app would: the Sentry
store endpoint, /v1/logs/{category}, the agent metrics endpoint and the cron
ping URLs. Nothing writes to the database directly, so this exercises token
auth, the tenant scoping the ingest handlers do, and the Postgres write path.
"""
import json, random, time, urllib.request, urllib.error, datetime as dt, uuid, sys

BASE = "http://localhost:8080"
EMAIL, PASSWORD = "admin@example.com", "kissops-dev-2026"
random.seed(20260910)


def call(method, path, body=None, headers=None, cookie=None, raw=False):
    url = BASE + path
    data = None
    h = dict(headers or {})
    if body is not None:
        data = body if raw else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    if cookie:
        h["Cookie"] = "sess=" + cookie
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            raw_body = r.read()
            try:
                return r.status, json.loads(raw_body)
            except Exception:
                return r.status, raw_body
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def login():
    st, out = call("POST", "/api/v1/auth/login", {"email": EMAIL, "password": PASSWORD})
    if st != 200:
        sys.exit(f"login failed: {st} {out}")
    return out["signed_cookie"]


def ensure_project(cookie, name, slug):
    st, out = call("GET", "/api/v1/projects", cookie=cookie)
    for p in (out or {}).get("projects", []):
        if p["slug"] == slug:
            st2, d = call("GET", f"/api/v1/projects/{p['id']}", cookie=cookie)
            return p["id"], d["active_token"]["token"]
    st, out = call("POST", "/api/v1/projects", {"name": name, "slug": slug}, cookie=cookie)
    if st != 201:
        sys.exit(f"create project {slug}: {st} {out}")
    return out["project"]["id"], out["token"]["token"]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f000Z")


# --- fixtures ---------------------------------------------------------------
ERRORS = [
    ("ValueError", "invalid literal for int() with base 10: 'NaN'", "checkout", "shop/views.py", 91),
    ("KeyError", "'order_id'", "fulfil", "shop/tasks.py", 203),
    ("ConnectionError", "connection to payments-api timed out after 5s", "charge", "shop/payments.py", 44),
    ("IntegrityError", "duplicate key value violates unique constraint", "create_order", "shop/models.py", 118),
    ("PermissionError", "[Errno 13] Permission denied: '/var/lib/exports/report.csv'", "export", "shop/reports.py", 77),
    ("TimeoutError", "warehouse stock sync exceeded 30s budget", "sync_stock", "shop/jobs.py", 12),
]
LOG_LINES = [
    ("info", "cart.render items=%d total_eur=%.2f"),
    ("info", "checkout.begin user=%d cart_value_eur=%.2f"),
    ("warning", "payments.retry attempt=%d gateway=stripe"),
    ("error", "payments.declined code=insufficient_funds order=%d amount_eur=%.2f"),
    ("info", "search.query results=%d latency_ms=%.1f"),
    ("warning", "stock.low sku=SKU-%04d remaining=%d"),
]
ROUTES = [
    ("GET /", 200, 40), ("GET /products", 200, 90), ("GET /products/{slug}", 200, 120),
    ("POST /cart", 200, 160), ("POST /checkout", 200, 420), ("GET /healthz", 200, 3),
    ("GET /admin/orders", 200, 310), ("POST /api/webhook/stripe", 200, 75),
]


def feed_project(token, project_label, days, err_rate, log_per_day):
    now = dt.datetime.now(dt.timezone.utc)
    n_err = n_log = n_tx = 0

    # Errors, spread over the window, weighted so a couple of groups dominate.
    for d in range(days):
        day = now - dt.timedelta(days=d)
        for _ in range(random.randint(*err_rate)):
            typ, val, fn, fl, ln = random.choices(ERRORS, weights=[6, 4, 3, 2, 1, 1])[0]
            ts = day - dt.timedelta(seconds=random.randint(0, 86399))
            body = {
                "event_id": uuid.uuid4().hex,
                "timestamp": iso(ts),
                "level": random.choices(["error", "warning", "fatal"], weights=[8, 3, 1])[0],
                "platform": "python",
                "release": random.choice(["shop@2026.9.1", "shop@2026.9.2", "shop@2026.9.3"]),
                "environment": "production",
                "server_name": f"web-{random.randint(1,3)}",
                "exception": {"values": [{"type": typ, "value": val, "stacktrace": {"frames": [
                    {"function": "handle", "filename": "django/core/handlers/base.py", "lineno": 197},
                    {"function": fn, "filename": fl, "lineno": ln},
                ]}}]},
                "tags": {"customer_tier": random.choice(["free", "pro", "enterprise"])},
            }
            st, _ = call("POST", "/api/1/store/", body,
                         headers={"X-Sentry-Auth": f"Sentry sentry_key={token}"})
            if st == 202:
                n_err += 1

    # Logs, in batches, across all three categories.
    for d in range(days):
        day = now - dt.timedelta(days=d)
        for category, count in (("app", log_per_day), ("access", log_per_day * 2), ("audit", 3)):
            events = []
            for _ in range(count):
                ts = day - dt.timedelta(seconds=random.randint(0, 86399))
                if category == "access":
                    route, code, _ = random.choice(ROUTES)
                    verb, path = route.split(" ", 1)
                    raw = f'{random.randint(1,254)}.{random.randint(1,254)}.12.9 - "{verb} {path}" {code} {random.randint(200,9000)} {random.randint(2,900)}ms'
                    lvl = "info"
                elif category == "audit":
                    raw = random.choice([
                        f"user.login email=alice@acme-agency.com ip=10.0.0.{random.randint(2,250)}",
                        f"order.refund order={random.randint(1000,9999)} by=bob@acme-agency.com amount_eur={random.randint(10,400)}.00",
                        f"settings.change key=retention.app_days from=7 to=14 by=admin@example.com",
                    ])
                    lvl = "info"
                else:
                    lvl, tmpl = random.choice(LOG_LINES)
                    raw = tmpl % tuple(
                        random.randint(1, 999) if s == "d" else round(random.uniform(1, 400), 2)
                        for s in [c for c in tmpl.split("%")[1:] for c in [c[0]]]
                    ) if "%" in tmpl else tmpl
                events.append({"ts": iso(ts), "level": lvl, "source": project_label, "raw": raw})
            st, _ = call("POST", f"/v1/logs/{category}", {"events": events},
                         headers={"Authorization": "Bearer " + token})
            if st == 202:
                n_log += len(events)

    # Endpoint performance, as Sentry transactions.
    for d in range(min(days, 3)):
        day = now - dt.timedelta(days=d)
        for route, code, base_ms in ROUTES:
            for _ in range(random.randint(8, 25)):
                ts = day - dt.timedelta(seconds=random.randint(0, 86399))
                ms = max(1, int(random.gauss(base_ms, base_ms * 0.4)))
                body = {
                    "event_id": uuid.uuid4().hex, "type": "transaction",
                    "transaction": route, "platform": "python",
                    "start_timestamp": iso(ts), "timestamp": iso(ts + dt.timedelta(milliseconds=ms)),
                    "contexts": {"trace": {"op": "http.server", "status": "ok",
                                           "trace_id": uuid.uuid4().hex, "span_id": uuid.uuid4().hex[:16]}},
                    "request": {"method": route.split(" ")[0], "url": "http://shop.local" + route.split(" ", 1)[1]},
                }
                hdr = json.dumps({"event_id": body["event_id"]})
                item = json.dumps(body)
                envelope = (hdr + "\n" +
                            json.dumps({"type": "transaction", "length": len(item)}) + "\n" +
                            item + "\n").encode()
                st, _ = call("POST", "/api/1/envelope/", envelope, raw=True,
                             headers={"X-Sentry-Auth": f"Sentry sentry_key={token}",
                                      "Content-Type": "application/x-sentry-envelope"})
                if st == 202:
                    n_tx += 1
    return n_err, n_log, n_tx


def feed_metrics(token, hosts, hours):
    now = dt.datetime.now(dt.timezone.utc)
    n = 0
    for host, agent_id, profile in hosts:
        samples = []
        for h in range(hours * 6):  # every 10 minutes
            ts = now - dt.timedelta(minutes=10 * h)
            base_cpu, base_mem, base_disk = profile
            samples.append({
                "ts": iso(ts),
                "cpu_pct": round(min(99.0, max(1.0, random.gauss(base_cpu, 12))), 2),
                "mem_pct": round(min(99.0, max(5.0, random.gauss(base_mem, 6))), 2),
                "swap_pct": round(max(0.0, random.gauss(3, 2)), 2),
                "disk_pct": round(min(99.0, max(5.0, base_disk + h * 0.01)), 2),
                "inodes_pct": round(random.uniform(2, 18), 2),
                "load1": round(max(0.0, random.gauss(base_cpu / 25, 0.4)), 2),
                "load5": round(max(0.0, random.gauss(base_cpu / 28, 0.3)), 2),
                "load15": round(max(0.0, random.gauss(base_cpu / 30, 0.2)), 2),
                "net_rx_bps": round(random.uniform(1e5, 8e6), 0),
                "net_tx_bps": round(random.uniform(1e5, 5e6), 0),
            })
        st, out = call("POST", "/v1/agent/metrics",
                       {"agent_id": agent_id, "hostname": host, "metrics": samples},
                       headers={"Authorization": "Bearer " + token})
        if st in (200, 202):
            n += len(samples)
        else:
            print(f"   metrics {host}: {st} {out}")
    return n


if __name__ == "__main__":
    cookie = login()
    print("logged in")
    total = {}
    for name, slug, days, err, logs in [
        ("Acme Shop (Django)", "acme-shop", 12, (4, 14), 40),
        ("Acme API", "acme-api", 12, (1, 5), 25),
        ("Client: Bolt Logistics", "bolt-logistics", 8, (0, 3), 15),
    ]:
        pid, token = ensure_project(cookie, name, slug)
        e, l, t = feed_project(token, slug, days, err, logs)
        print(f"  {slug:16} errors={e:4} logs={l:5} transactions={t:4}")
        total[slug] = (pid, token)
        if slug == "acme-shop":
            m = feed_metrics(token, [
                ("web-1.fr-par", "agent-web1-0001", (35, 62, 41)),
                ("db-1.fr-par", "agent-db1-0001", (58, 78, 67)),
                ("worker-1.fr-par", "agent-wk1-0001", (22, 44, 29)),
            ], hours=48)
            print(f"  {'metrics':16} samples={m}")
    print(json.dumps({k: v[0] for k, v in total.items()}, indent=2))
