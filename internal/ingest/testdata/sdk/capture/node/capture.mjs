import * as Sentry from "@sentry/node";
const port = process.argv[2];
Sentry.init({
  dsn: `http://cafebabe@127.0.0.1:${port}/1`,
  environment: "capture", release: "capture-1.0.0", serverName: "capture-host",
  tracesSampleRate: 1.0,
});
function renderCart(cart) { return cart.items.map((i) => i.name); }
await Sentry.startSpan({ op: "http.server", name: "GET /cart" }, async () => {
  try { renderCart({}); } catch (e) { Sentry.captureException(e); }
});
await Sentry.flush(5000);
