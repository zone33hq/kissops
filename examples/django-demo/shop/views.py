"""Views for the demo ecommerce site.

Each route is designed to either succeed (and emit info logs) or fail in a
realistic way (raising an exception that the Sentry SDK captures). Keep the
distribution of failures broad — different exception classes, different
stack shapes — so the grouping pipeline gets a varied workout.
"""
import logging
import random
import time
from decimal import Decimal, DivisionByZero

from django.http import HttpResponse, JsonResponse, HttpResponseNotFound
from django.shortcuts import render

from .alerts_emit import emit_alert
from .catalog import PRODUCTS, PRODUCTS_BY_SLUG, POSTS, POSTS_BY_SLUG

log = logging.getLogger("shop")
audit = logging.getLogger("audit")  # ships to /v1/logs/audit (30-day retention)


# --- Public storefront ----------------------------------------------------

def home(request):
    log.debug("home.cache lookup=featured hit=%s", random.random() > 0.15)
    log.info("home.render visitors=%d", random.randint(1, 50))
    # Simulate the occasional fresh login — 10% of homepage hits — so the
    # audit channel has a steady low-volume signal in the demo.
    if random.random() < 0.10:
        audit.info(
            "session.login user_id=%d ip=%s method=password",
            random.randint(1, 999),
            request.META.get("REMOTE_ADDR", "203.0.113.42"),
        )
    return render(request, "shop/home.html", {
        "featured": random.sample(PRODUCTS, 4),
        "posts": POSTS[:2],
    })


def healthz(request):
    return HttpResponse("ok")


def product_list(request):
    category = request.GET.get("category")
    products = [p for p in PRODUCTS if not category or p.category == category]
    log.debug("products.query category=%s ms=%d", category or "all", random.randint(2, 40))
    log.info("products.list category=%s count=%d", category or "all", len(products))
    return render(request, "shop/product_list.html", {
        "products": products,
        "category": category,
    })


def product_detail(request, slug):
    product = PRODUCTS_BY_SLUG.get(slug)
    if product is None:
        # Unknown slug → 404 (handled, no Sentry event).
        log.warning("products.detail.miss slug=%s", slug)
        return HttpResponseNotFound("not found")
    if product.stock == 0:
        # Out of stock is a normal business state: render the page. Only a
        # rare inventory desync (stock says 0, reservation says otherwise)
        # raises, which is what a real shop would actually page on.
        if random.random() < 0.02:
            raise OutOfStockError(f"product {product.id} is out of stock")
        log.warning("products.detail.out_of_stock slug=%s id=%s", slug, product.id)
    log.debug("products.detail.cache slug=%s hit=%s", slug, random.random() > 0.3)
    log.info("products.detail slug=%s id=%s", slug, product.id)
    return render(request, "shop/product_detail.html", {"product": product})


# --- Cart / checkout ------------------------------------------------------

def cart(request):
    items = random.sample(PRODUCTS, random.randint(1, 3))
    subtotal = sum(p.price_cents for p in items)
    log.debug("cart.pricing rules=%d ms=%d", random.randint(2, 6), random.randint(1, 12))
    log.info("cart.render items=%d subtotal=%d", len(items), subtotal)
    return render(request, "shop/cart.html", {"items": items, "subtotal_cents": subtotal})


def checkout(request):
    """A small grab-bag of realistic failure modes plus a happy path."""
    roll = random.random()
    if roll < 0.004:
        # Payment gateway flake
        audit.warning(
            "payment.failure provider=stripe reason=upstream_502 retries=3 user_id=%d",
            random.randint(1, 999),
        )
        raise PaymentGatewayError("stripe upstream returned 502 after 3 retries")
    if roll < 0.006:
        # Math bug
        total = Decimal("100")
        discount = Decimal("0")
        # Intentional: triggers DivisionByZero on Decimal, distinct from int ZeroDivisionError
        unit_price = total / discount  # noqa: F841
    if roll < 0.008:
        # Pretend session lookup
        user_id = None
        return _user_email(user_id)  # raises TypeError
    amount = random.randint(2000, 18000)
    order_id = f"ord-{random.randint(10000, 99999)}"
    log.info("checkout.success amount_cents=%d", amount)
    audit.info(
        "checkout.completed order_id=%s amount_cents=%d currency=EUR user_id=%d",
        order_id, amount, random.randint(1, 999),
    )
    return JsonResponse({"status": "ok", "order_id": order_id})


def _user_email(user_id: int) -> str:
    # Lookup helper — present so the stack has > 1 frame for grouping tests.
    return f"user-{user_id.lower()}@example.com"  # AttributeError if not str, TypeError if None


# --- Search ---------------------------------------------------------------

def search(request):
    q = request.GET.get("q", "").strip()
    if not q:
        return render(request, "shop/search.html", {"query": "", "results": []})
    if random.random() < 0.004:
        # Pretend the search backend timed out.
        raise SearchBackendTimeout(f"elastic timeout after 5s for query={q!r}")
    results = [p for p in PRODUCTS if q.lower() in p.name.lower() or q.lower() in p.description.lower()]
    log.info("search.query q=%r results=%d", q, len(results))
    return render(request, "shop/search.html", {"query": q, "results": results})


# --- API: orders ----------------------------------------------------------

def order_lookup(request, order_id):
    """KeyError carrying the UUID — exercises token-stripping in the grouper.

    Fires on ~3% of lookups: a sharding bug that only affects orders whose
    key landed on a rebalanced shard, not every order in the system.
    """
    if random.random() < 0.03:
        raise KeyError(f"order {order_id} missing in shard {random.randint(1, 8)}")
    log.info("orders.lookup order_id=%s hit=1", order_id)
    return JsonResponse({"order_id": order_id, "status": "shipped"})


# --- Blog -----------------------------------------------------------------

def blog_index(request):
    log.info("blog.index posts=%d", len(POSTS))
    return render(request, "shop/blog_index.html", {"posts": POSTS})


def blog_post(request, slug):
    post = POSTS_BY_SLUG.get(slug)
    if post is None:
        return HttpResponseNotFound("not found")
    log.info("blog.post slug=%s", slug)
    return render(request, "shop/blog_post.html", {"post": post})


# --- Account (intentionally broken) --------------------------------------

def account(request):
    """Mostly renders; on rare misconfig hits the flag path and raises —
    mirrors a feature half-rolled-out behind a flag that only some users hit."""
    user_id = random.randint(1, 999)
    audit.info("account.view user_id=%d", user_id)
    if random.random() < 0.01:
        flag = random.choice(["new_billing", "legacy_billing"])
        audit.warning(
            "account.access user_id=%d flag=%s ip=%s",
            user_id, flag, request.META.get("REMOTE_ADDR", ""),
        )
        emit_alert(
            dedup_key=f"account-flag-misconfig:{flag}",
            title=f"Account feature-flag misconfigured: {flag}",
            severity="warning",
            summary="The /account route was hit and the flag combination doesn't match a deployed migration.",
            flag=flag,
        )
        if flag == "new_billing":
            raise FeatureFlagMisconfiguration("new_billing rolled out before stripe-v3 migration")
        raise NotImplementedError("legacy account view retired in 2026-Q1")
    log.info("account.render user_id=%d", user_id)
    return JsonResponse({"user_id": user_id, "plan": "pro"})


# --- Slow / memory routes (vitals demo) ----------------------------------

def slow(request):
    delay = random.uniform(2.0, 6.0)
    log.warning("slow.request delay=%.2fs", delay)
    time.sleep(delay)
    return JsonResponse({"slept_seconds": round(delay, 2)})


_LEAK_BUFFER: list[bytes] = []


def memory_leak(request):
    """Intentionally retains 5MB per call. For vitals agent demos."""
    chunk = b"x" * (5 * 1024 * 1024)
    _LEAK_BUFFER.append(chunk)
    log.warning("memory_leak.allocated mb=5 total_mb=%d", len(_LEAK_BUFFER) * 5)
    return JsonResponse({"buffer_mb": len(_LEAK_BUFFER) * 5})


def flaky_db(request):
    if random.random() < 0.012:
        raise DatabaseConnectionLost("psycopg2.OperationalError: server closed the connection unexpectedly")
    log.info("flaky_db.ok")
    return JsonResponse({"status": "ok"})


def webhook(request):
    remote = request.META.get("REMOTE_ADDR", "")
    if random.random() < 0.015:
        audit.warning(
            "webhook.signature_invalid provider=acme remote=%s ua=%s",
            remote, request.META.get("HTTP_USER_AGENT", "")[:60],
        )
        emit_alert(
            dedup_key="webhook-signature-invalid:acme",
            title="Repeated webhook signature mismatches from acme",
            severity="error",
            summary="HMAC verification has failed for incoming webhooks.",
            remote=remote,
        )
        raise InvalidWebhookSignature("hmac mismatch for provider=acme")
    log.info("webhook.accepted")
    audit.info("webhook.accepted provider=acme remote=%s", remote)
    return JsonResponse({"status": "accepted"})


# --- Custom exception classes (give grouping varied surfaces) ------------

class OutOfStockError(Exception):
    """Raised when a product is purchased while stock=0."""


class PaymentGatewayError(Exception):
    """Stripe/Mollie/etc. upstream failure."""


class SearchBackendTimeout(Exception):
    """Elastic/OpenSearch query timed out."""


class DatabaseConnectionLost(Exception):
    """Postgres or read-replica dropped the connection."""


class InvalidWebhookSignature(Exception):
    """HMAC verification failed on an incoming webhook."""


class FeatureFlagMisconfiguration(Exception):
    """Code path enabled by a flag that depends on incomplete migration."""
