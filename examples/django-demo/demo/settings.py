import os
from pathlib import Path

import sentry_sdk
from sentry_sdk.integrations.django import DjangoIntegration
from sentry_sdk.integrations.logging import LoggingIntegration

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "insecure-demo-key")
DEBUG = os.environ.get("DJANGO_DEBUG", "0") == "1"
ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "shop",
]

MIDDLEWARE = [
    "shop.latency_middleware.LatencyMiddleware",
    "django.middleware.common.CommonMiddleware",
    "shop.access_middleware.AccessLogMiddleware",
]

ROOT_URLCONF = "demo.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "shop.context_processors.kissops_public_dsn",
            ]
        },
    }
]
WSGI_APPLICATION = "demo.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"simple": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {
        "console":       {"class": "logging.StreamHandler", "formatter": "simple"},
        "kissops_app":   {"class": "shop.logsink.KissOpsHandler", "level": "DEBUG"},
        "kissops_audit": {"class": "shop.logsink.KissOpsHandler", "level": "INFO",
                          "category": "audit"},
    },
    "root":    {"handlers": ["console", "kissops_app"], "level": "INFO"},
    "loggers": {
        "shop":   {"handlers": ["console", "kissops_app"],   "level": "DEBUG", "propagate": False},
        "django": {"handlers": ["console", "kissops_app"],   "level": "INFO", "propagate": False},
        "audit":  {"handlers": ["console", "kissops_audit"], "level": "INFO", "propagate": False},
    },
}

# --- Sentry SDK pointed at KissOPS ---
# KISSOPS_DSN is a Sentry-compatible DSN (<scheme>://<ingest-token>@<host>/<dsn_id>),
# so it is handed straight to the SDK — no parsing needed here.
# Django's debug page redacts settings by name (API, KEY, PASS, SECRET, …) and
# does not redact this one, so it would print in full on an unhandled error:
# DEBUG stays off anywhere the DSN is real.
KISSOPS_DSN = os.environ.get("KISSOPS_DSN", "")

# KISSOPS_PUBLIC_DSN is the browser-safe DSN kissops-cli apply emits when
# kissops.yaml declares `browser:`. It can only send error events, so it is
# the one KissOPS value that may reach a page. It gets there through the
# context processor below and the <meta> tag in _base.html — never through
# KISSOPS_DSN, which is the server secret.
KISSOPS_PUBLIC_DSN = os.environ.get("KISSOPS_PUBLIC_DSN", "")

# Named once so the server SDK below and the browser SDK (via the context
# processor + _base.html) always report the same release/environment.
KISSOPS_RELEASE = os.environ.get("RELEASE", "demo@dev")
KISSOPS_ENVIRONMENT = os.environ.get("ENVIRONMENT", "demo")

if KISSOPS_DSN:
    sentry_sdk.init(
        dsn=KISSOPS_DSN,
        integrations=[
            DjangoIntegration(),
            LoggingIntegration(level=None, event_level=None),  # add breadcrumbs only
        ],
        send_default_pii=False,
        # Send a Sentry transaction envelope for every request so the
        # KissOPS Endpoints page has data to show. Drop to ~0.1 in
        # production-volume demos.
        traces_sample_rate=float(os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "1.0")),
        release=KISSOPS_RELEASE,
        environment=KISSOPS_ENVIRONMENT,
        max_breadcrumbs=30,
    )
