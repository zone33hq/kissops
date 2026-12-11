"""Posts one access-log row per request to /v1/logs/access.

Lives next to `logsink.KissOpsHandler` but ships rows as JSON objects
(method, path, status, duration_ms) so the firehose can render them clearly.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from queue import Queue, Empty
from urllib import request as urlrequest

from . import kissops_dsn


class AccessLogMiddleware:
    BATCH_SECONDS = 1.0
    BATCH_SIZE = 100

    def __init__(self, get_response):
        self.get_response = get_response
        self.base_url, self.token = kissops_dsn.from_env()
        self.source = os.environ.get("HOSTNAME") or socket.gethostname()
        self._queue: Queue = Queue()
        if self.base_url and self.token:
            threading.Thread(target=self._worker, name="kissops-access", daemon=True).start()

    def __call__(self, request):
        t0 = time.time()
        response = self.get_response(request)
        dt_ms = int((time.time() - t0) * 1000)
        if self.base_url and self.token:
            payload = {
                "method":      request.method,
                "path":        request.get_full_path(),
                "status":      response.status_code,
                "duration_ms": dt_ms,
                "remote":      request.META.get("REMOTE_ADDR", ""),
            }
            ev = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
                "level": "info",
                "source": self.source,
                "raw": json.dumps(payload),
            }
            self._queue.put(ev)
        return response

    def _worker(self):
        url = f"{self.base_url}/v1/logs/access"
        buf: list[dict] = []
        last_flush = time.time()
        while True:
            try:
                buf.append(self._queue.get(timeout=0.5))
            except Empty:
                pass
            if len(buf) >= self.BATCH_SIZE or (buf and time.time() - last_flush >= self.BATCH_SECONDS):
                self._flush(url, buf)
                buf.clear()
                last_flush = time.time()

    def _flush(self, url, events):
        body = json.dumps({"events": events}).encode("utf-8")
        req = urlrequest.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
        })
        try:
            urlrequest.urlopen(req, timeout=5).read()
        except Exception:
            pass
