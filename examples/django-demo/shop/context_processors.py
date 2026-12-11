"""Exposes the browser-safe DSN to templates — never KISSOPS_DSN, the server
secret. Also passes along the release/environment tags so the browser SDK
reports under the same values as the server-side Sentry SDK in settings.py.
"""
from django.conf import settings


def kissops_public_dsn(request):
    return {
        "kissops_public_dsn": settings.KISSOPS_PUBLIC_DSN,
        "kissops_release": settings.KISSOPS_RELEASE,
        "kissops_environment": settings.KISSOPS_ENVIRONMENT,
    }
