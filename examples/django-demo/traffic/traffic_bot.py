"""Continuously hits the demo Django app to generate a realistic mix
of successful traffic and intentional failures.

Configuration via environment variables:
  TARGET_URL    base URL of the Django demo  (default: http://web:8000)
  RPS           target requests per second   (default: 2)
  RUN_SECONDS   total runtime, 0=forever     (default: 0)
"""
from __future__ import annotations

import logging
import os
import random
import sys
import time
import uuid

import requests

TARGET = os.environ.get("TARGET_URL", "http://web:8000").rstrip("/")
RPS = float(os.environ.get("RPS", "2"))
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "0"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s traffic %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("traffic")

# (path, weight) — heavier weights run more often.
# Route weights model a real storefront. The failure rate lives in the
# views, not here: every route below succeeds most of the time, for an
# aggregate error rate of ~0.5% — what a healthy production site looks
# like. Do not raise these to make the demo 'busier'; raise RPS instead.
ROUTES = [
    ("/",                                   8),
    ("/products/",                          6),
    ("/products/?category=apparel",         2),
    ("/products/?category=home",            2),
    ("/products/linen-shirt/",              4),
    ("/products/wool-jumper/",              4),
    ("/products/ceramic-mug/",              4),
    ("/products/scented-candle/",           2),   # stock=0 → rare OutOfStockError
    ("/products/unknown-thing/",            1),   # 404
    ("/cart/",                              3),
    ("/checkout/",                          5),   # random failures inside
    ("/search/?q=linen",                    2),
    ("/search/?q=mug",                      2),
    ("/search/?q=xyz",                      1),
    ("/blog/",                              2),
    ("/blog/notes-on-merino/",              1),
    ("/account/",                           1),   # always raises
    ("/flaky-db/",                          2),
    ("/webhook/",                           2),
    ("/slow/",                              1),
]

ORDER_ROUTE = "/api/orders/{uuid}/"   # ~3% KeyError with a UUID, exercises the grouper
ORDER_WEIGHT = 3


def pick_route() -> str:
    routes = ROUTES + [(ORDER_ROUTE, ORDER_WEIGHT)]
    paths, weights = zip(*routes)
    path = random.choices(paths, weights=weights, k=1)[0]
    if "{uuid}" in path:
        path = path.format(uuid=uuid.uuid4())
    return path


def main() -> None:
    interval = 1.0 / max(RPS, 0.01)
    log.info("starting target=%s rps=%.2f interval=%.3fs duration=%s",
             TARGET, RPS, interval, RUN_SECONDS or "forever")

    started = time.time()
    sent = 0
    while True:
        path = pick_route()
        url = TARGET + path
        t0 = time.time()
        try:
            resp = requests.get(url, timeout=15, allow_redirects=False)
            dt_ms = int((time.time() - t0) * 1000)
            log.info("%s %s %dms", resp.status_code, path, dt_ms)
        except requests.RequestException as e:
            log.warning("err %s : %s", path, e)
        sent += 1
        if RUN_SECONDS and time.time() - started >= RUN_SECONDS:
            log.info("done after %d requests", sent)
            return
        time.sleep(interval)


if __name__ == "__main__":
    main()
