// Desktop alert popups. A per-browser convenience, not a notification channel:
// nothing here is recorded on the alert and the escalator never counts on it.
(function () {
  'use strict';

  var MODE_KEY = 'kissops.popup.mode';
  var SINCE_KEY = 'kissops.popup.since';
  var SEEN_KEY = 'kissops.popup.seen';
  var CHECKED_KEY = 'kissops.popup.checked';
  var POLL_MS = 30000;
  var SEEN_MAX = 200; // the feed overlaps ten minutes on purpose; dedup here
  var FLOOD = 3;      // more than this in one poll becomes a single popup

  var stopped = false; // set when the session expired; cleared by a page load
  var notice = '';     // one-off status text, e.g. the permission refusal
  var releaseLock = null; // settles the Web Lock promise so another tab can poll

  // Storage can throw (private mode, blocked site data). Never let it break a page.
  function get(key, fallback) {
    try {
      var v = window.localStorage.getItem(key);
      return v === null ? fallback : v;
    } catch (e) {
      return fallback;
    }
  }
  function set(key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) { /* ignore */ }
  }

  function mode() {
    var m = get(MODE_KEY, 'off');
    return m === 'mine' || m === 'all' ? m : 'off';
  }

  // Why popups cannot work in this browser at all, or '' when they can.
  function unavailable() {
    if (!('Notification' in window)) return 'not supported in this browser';
    if (!window.isSecureContext) return 'needs HTTPS';
    return '';
  }

  function active() {
    return !stopped && !unavailable() && mode() !== 'off' && Notification.permission === 'granted';
  }

  function seenKeys() {
    try {
      var v = JSON.parse(get(SEEN_KEY, '[]'));
      return Array.isArray(v) ? v : [];
    } catch (e) {
      return [];
    }
  }

  // Returns false when the browser refuses to build the notification (for
  // example "Illegal constructor" on Chrome for Android). Never throws.
  // renotify: a second page for the same alert (same tag) must alert again
  // instead of replacing the first popup silently.
  function show(title, body, tag, url, sticky) {
    try {
      var n = new Notification(title, { body: body, tag: tag, renotify: true, requireInteraction: !!sticky });
      n.onclick = function () {
        window.focus();
        if (url) window.location.href = url;
        n.close();
      };
      return true;
    } catch (e) {
      return false;
    }
  }

  // silent: the first poll after choosing a mode has no cursor. Whatever it
  // returns is old news; remember it so the overlap does not pop it later.
  function present(alerts, silent) {
    var seen = seenKeys();
    var fresh = alerts.filter(function (a) { return seen.indexOf(a.key) === -1; });
    if (!fresh.length) return;
    set(SEEN_KEY, JSON.stringify(seen.concat(fresh.map(function (a) { return a.key; })).slice(-SEEN_MAX)));
    if (silent) return;
    if (fresh.length > FLOOD) {
      show(fresh.length + ' new alerts', 'Open KissOPS to see them.', 'kissops-flood', '/alerts', false);
      return;
    }
    fresh.forEach(function (a) {
      var body = (a.project ? a.project + ' · ' : '') + a.reason;
      show('[' + a.severity + '] ' + a.title, body, a.id, a.url, a.severity === 'critical');
    });
  }

  function expired() {
    if (stopped) return;
    stopped = true;
    show('KissOPS session expired', 'Desktop popups are paused until you sign in again.', 'kissops-session', '/login', false);
    // Free the lock: a waiting tab, or one loaded after signing in again, takes over.
    if (releaseLock) { releaseLock(); releaseLock = null; }
  }

  function poll() {
    if (!active()) return Promise.resolve();
    var since = get(SINCE_KEY, '');
    var url = '/alerts/feed?mode=' + mode() + (since ? '&since=' + encodeURIComponent(since) : '');
    // redirect: 'manual' so an expired session (303 to /login) is seen as a
    // redirect instead of being followed into a 200 login page.
    return fetch(url, { credentials: 'same-origin', redirect: 'manual', headers: { Accept: 'application/json' } })
      .then(function (res) {
        if (res.type === 'opaqueredirect' || res.status === 401) { expired(); return null; }
        return res.ok ? res.json() : null;
      })
      .then(function (data) {
        if (!data || !data.now) return;
        set(SINCE_KEY, data.now); // the server's clock, never ours
        set(CHECKED_KEY, String(Date.now()));
        present(data.alerts || [], !since);
      })
      .catch(function () { /* offline or mid-deploy: try again next round */ });
  }

  function loop() {
    poll().then(function () {
      if (!stopped) window.setTimeout(loop, POLL_MS);
    });
  }

  // One tab polls. The lock is held for the life of the tab (the promise only
  // settles when the session expires) and passes to a waiting tab when this
  // one closes or expires.
  function start() {
    if (unavailable()) return;
    if (navigator.locks && navigator.locks.request) {
      navigator.locks.request('kissops-popup', function () {
        return new Promise(function (resolve) { releaseLock = resolve; loop(); });
      });
    } else {
      loop();
    }
  }

  // ---- The control on the Alerts page -------------------------------------

  var ON = ['bg-indigo-600', 'text-white'];
  var OFF = ['bg-slate-800', 'text-slate-300', 'hover:bg-slate-700'];

  function statusText() {
    var why = unavailable();
    if (why) return why;
    if (notice) return notice;
    if (mode() === 'off') return '';
    if (Notification.permission !== 'granted') return "blocked in this browser's site settings";
    if (stopped) return 'session expired';
    var at = parseInt(get(CHECKED_KEY, ''), 10);
    if (!at) return 'waiting for the first check';
    return 'last checked ' + Math.max(0, Math.round((Date.now() - at) / 1000)) + 's ago';
  }

  function render() {
    var root = document.getElementById('popup-control');
    if (!root) return;
    root.hidden = false;
    var why = unavailable();
    var current = mode();
    if (!why && current !== 'off' && Notification.permission !== 'granted') current = 'off';
    Array.prototype.forEach.call(root.querySelectorAll('[data-popup-mode]'), function (btn) {
      var on = btn.getAttribute('data-popup-mode') === current;
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      btn.disabled = !!why;
      (on ? OFF : ON).forEach(function (c) { btn.classList.remove(c); });
      (on ? ON : OFF).forEach(function (c) { btn.classList.add(c); });
    });
    var testBtn = root.querySelector('[data-popup-test]');
    if (testBtn) testBtn.hidden = !!why || current === 'off';
    var status = root.querySelector('[data-popup-status]');
    if (status) status.textContent = statusText();
    var help = document.getElementById('popup-help');
    if (help) help.hidden = !!why || current === 'off';
  }

  function choose(next) {
    notice = '';
    if (next === 'off') {
      set(MODE_KEY, 'off');
      render();
      return;
    }
    Notification.requestPermission().then(function (permission) {
      if (permission !== 'granted') {
        set(MODE_KEY, 'off');
        notice = "blocked in this browser's site settings";
        render();
        return;
      }
      set(MODE_KEY, next);
      set(SINCE_KEY, ''); // forget the cursor: the next poll is the silent one
      render();
      poll().then(render);
    });
  }

  function wire() {
    var root = document.getElementById('popup-control');
    if (!root) return;
    root.addEventListener('click', function (ev) {
      var target = ev.target;
      if (!target || !target.getAttribute) return;
      var next = target.getAttribute('data-popup-mode');
      if (next) { choose(next); return; }
      if (target.hasAttribute('data-popup-test')) {
        notice = '';
        if (!show('[test] KissOPS desktop popup', 'This is what a new alert will look like.', 'kissops-test', '/alerts', false)) {
          notice = 'could not show a notification in this browser';
          render();
        }
      }
    });
    render();
    window.setInterval(render, 5000); // keeps "last checked Ns ago" honest
  }

  window.kissopsPopup = { poll: poll, mode: mode };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { wire(); start(); });
  } else {
    wire();
    start();
  }
})();
