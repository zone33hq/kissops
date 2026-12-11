import sys, sentry_sdk

port = sys.argv[1]
sentry_sdk.init(
    dsn=f"http://cafebabe@127.0.0.1:{port}/1",
    environment="capture", release="capture-1.0.0", server_name="capture-host",
    traces_sample_rate=1.0, send_default_pii=False,
)

def checkout(order_id):
    items = {"a": 1}
    return items[order_id]

with sentry_sdk.start_transaction(op="http.server", name="GET /checkout"):
    try:
        checkout("missing")
    except KeyError:
        sentry_sdk.capture_exception()
sentry_sdk.flush(timeout=5)
