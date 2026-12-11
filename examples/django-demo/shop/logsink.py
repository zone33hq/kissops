"""Pushes Python logging records to KissOPS `/v1/logs/{category}`.

Buffers in memory; flushes every BATCH_SECONDS or BATCH_SIZE records.
Configured per-category via constructor argument. Safe no-op if KISSOPS_DSN
is unset or malformed (base/token stay empty).
"""
from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from queue import Queue, Empty
from urllib import request as urlrequest

from . import kissops_dsn


class KissOpsHandler(logging.Handler):
    BATCH_SIZE = 50
    BATCH_SECONDS = 2.0

    def __init__(self, category: str = "app", base_url: str | None = None,
                 token: str | None = None, source: str | None = None,
                 level: int = logging.INFO) -> None:
        super().__init__(level=level)
        self.category = category
        dsn_base, dsn_token = kissops_dsn.from_env()
        self.base_url = (base_url or dsn_base).rstrip("/")
        self.token = token or dsn_token
        self.source = source or os.environ.get("HOSTNAME") or socket.gethostname()
        self._queue: Queue = Queue()
        self._stop = threading.Event()
        if self.base_url and self.token:
            self._thread = threading.Thread(target=self._worker, name=f"kissops-{category}", daemon=True)
            self._thread.start()

    def emit(self, record: logging.LogRecord) -> None:
        if not self.base_url or not self.token:
            return
        try:
            event = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + ".%03dZ" % record.msecs,
                "level": record.levelname.lower(),
                "source": self.source,
                "raw": record.getMessage(),
            }
            self._queue.put(event)
        except Exception:
            self.handleError(record)

    def _worker(self) -> None:
        url = f"{self.base_url}/v1/logs/{self.category}"
        buf: list[dict] = []
        last_flush = time.time()
        while not self._stop.is_set():
            try:
                buf.append(self._queue.get(timeout=0.5))
            except Empty:
                pass
            if len(buf) >= self.BATCH_SIZE or (buf and time.time() - last_flush >= self.BATCH_SECONDS):
                self._flush(url, buf)
                buf.clear()
                last_flush = time.time()
        if buf:
            self._flush(url, buf)

    def _flush(self, url: str, events: list[dict]) -> None:
        body = json.dumps({"events": events}).encode("utf-8")
        req = urlrequest.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
        })
        try:
            urlrequest.urlopen(req, timeout=5).read()
        except Exception:
            pass  # best-effort

    def close(self) -> None:
        self._stop.set()
        super().close()
