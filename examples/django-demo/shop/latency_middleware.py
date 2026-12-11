"""Sleeps a realistic 60-250ms per request so the demo's endpoint timings
look like a typical I/O-bound web app, not a noop benchmark."""
from __future__ import annotations

import random
import time


class LatencyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        delay = random.gauss(0.120, 0.040)
        if delay < 0.060:
            delay = 0.060
        elif delay > 0.250:
            delay = 0.250
        time.sleep(delay)
        return self.get_response(request)
