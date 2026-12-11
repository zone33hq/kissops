import { expect, test, type Page } from '@playwright/test';

import { readState } from '../state';

/**
 * The feed's own behaviour (modes, scope, cursor) is covered in Go
 * (internal/e2e/journey_alert_feed_test.go). This spec covers what only a
 * browser can: the script's decisions about when to raise a notification. The
 * feed is stubbed so each case is exact, and window.Notification is replaced
 * so nothing reaches the OS.
 */

type FeedAlert = {
  key: string; id: string; title: string; severity: string;
  project: string; reason: string; url: string;
};

function alert(n: number, severity = 'error'): FeedAlert {
  return {
    key: `al_${n}`, id: `al_${n}`, title: `Alert number ${n}`, severity,
    project: 'seed', reason: 'fired', url: `/alerts/al_${n}`,
  };
}

/** Replaces Notification before any page script runs. */
async function stubNotification(page: Page, permission: 'granted' | 'denied') {
  await page.addInitScript((perm) => {
    const shown: unknown[] = [];
    (window as any).__shown = shown;
    class FakeNotification {
      static permission = perm === 'granted' ? 'default' : 'denied';
      static requestPermission() {
        FakeNotification.permission = perm;
        return Promise.resolve(perm);
      }
      onclick: (() => void) | null = null;
      constructor(title: string, opts: Record<string, unknown>) {
        shown.push({ title, ...opts });
      }
      close() {}
    }
    (window as any).Notification = FakeNotification;
  }, permission);
}

/** Serves the next queued batch on each feed request; records the URLs. */
async function stubFeed(page: Page, batches: FeedAlert[][]) {
  const calls: string[] = [];
  await page.route('**/alerts/feed*', async (route) => {
    calls.push(route.request().url());
    const alerts = batches.shift() ?? [];
    await route.fulfill({
      contentType: 'application/json',
      body: JSON.stringify({ now: new Date().toISOString(), alerts }),
    });
  });
  return calls;
}

const shown = (page: Page) => page.evaluate(() => (window as any).__shown as any[]);
const poll = (page: Page) => page.evaluate(() => (window as any).kissopsPopup.poll());

async function openAlerts(page: Page) {
  const st = readState();
  await page.context().addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);
  await page.goto('/alerts');
  await expect(page.locator('#popup-control')).toBeVisible();
}

test('popups are off by default and the test button is hidden', async ({ page }) => {
  await stubNotification(page, 'granted');
  const calls = await stubFeed(page, []);
  await openAlerts(page);

  await expect(page.locator('[data-popup-mode="off"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('[data-popup-test]')).toBeHidden();
  await poll(page);
  expect(calls).toHaveLength(0); // off means no requests at all
});

test('enabling is silent, then each new alert pops exactly once', async ({ page }) => {
  await stubNotification(page, 'granted');
  const calls = await stubFeed(page, [
    [alert(1)],            // first poll after enabling: marked seen, not shown
    [alert(1), alert(2)],  // overlap returns 1 again; only 2 is new
    [alert(1), alert(2)],  // nothing new
  ]);
  await openAlerts(page);

  await page.locator('[data-popup-mode="all"]').click();
  await expect(page.locator('[data-popup-mode="all"]')).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => calls.length).toBe(1);
  expect(calls[0]).toContain('mode=all');
  expect(calls[0]).not.toContain('since='); // no cursor yet
  expect(await shown(page)).toHaveLength(0);

  await poll(page);
  expect(calls[1]).toContain('since=');
  const first = await shown(page);
  expect(first).toHaveLength(1);
  expect(first[0].title).toBe('[error] Alert number 2');
  expect(first[0].body).toBe('seed · fired');
  expect(first[0].tag).toBe('al_2');
  expect(first[0].requireInteraction).toBe(false);
  expect(first[0].renotify).toBe(true);

  await poll(page);
  expect(await shown(page)).toHaveLength(1);
});

test('a critical alert stays until dismissed; a burst collapses into one popup', async ({ page }) => {
  await stubNotification(page, 'granted');
  await stubFeed(page, [
    [],
    [alert(10, 'critical')],
    [alert(11), alert(12), alert(13), alert(14), alert(15)],
  ]);
  await openAlerts(page);
  await page.locator('[data-popup-mode="all"]').click();
  await expect.poll(() => page.evaluate(() => localStorage.getItem('kissops.popup.since'))).not.toBeNull();

  await poll(page);
  let got = await shown(page);
  expect(got).toHaveLength(1);
  expect(got[0].requireInteraction).toBe(true);

  await poll(page);
  got = await shown(page);
  expect(got).toHaveLength(2);
  expect(got[1].title).toBe('5 new alerts');
});

test('the test button shows a sample without calling the server', async ({ page }) => {
  await stubNotification(page, 'granted');
  const calls = await stubFeed(page, [[]]);
  await openAlerts(page);
  await page.locator('[data-popup-mode="mine"]').click();
  await expect.poll(() => calls.length).toBe(1);

  await page.locator('[data-popup-test]').click();
  const got = await shown(page);
  expect(got).toHaveLength(1);
  expect(got[0].title).toContain('KissOPS');
  expect(calls).toHaveLength(1);
});

test('a refused permission leaves popups off and says why', async ({ page }) => {
  await stubNotification(page, 'denied');
  const calls = await stubFeed(page, []);
  await openAlerts(page);

  await page.locator('[data-popup-mode="all"]').click();
  await expect(page.locator('[data-popup-mode="off"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('[data-popup-status]')).toContainText("blocked in this browser's site settings");
  expect(await page.evaluate(() => localStorage.getItem('kissops.popup.mode'))).toBe('off');
  expect(calls).toHaveLength(0);
});

test('an expired session stops the poll and says so once', async ({ page }) => {
  await stubNotification(page, 'granted');
  await openAlerts(page);
  let hits = 0;
  await page.route('**/alerts/feed*', async (route) => {
    hits += 1;
    if (hits === 1) {
      await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ now: new Date().toISOString(), alerts: [] }) });
      return;
    }
    await route.fulfill({ status: 401, body: 'unauthorized' });
  });
  await page.locator('[data-popup-mode="all"]').click();
  await expect.poll(() => hits).toBe(1);

  await poll(page);
  await poll(page);
  const got = await shown(page);
  expect(got).toHaveLength(1);
  expect(got[0].title).toBe('KissOPS session expired');
  expect(hits).toBe(2); // the second poll after expiry made no request
});

const heldLocks = (page: Page) =>
  page.evaluate(async () => {
    const q = await navigator.locks.query();
    return (q.held ?? []).filter((l) => l.name === 'kissops-popup').length;
  });

test('an expired session releases the polling lock', async ({ page }) => {
  await stubNotification(page, 'granted');
  await openAlerts(page);
  let hits = 0;
  await page.route('**/alerts/feed*', async (route) => {
    hits += 1;
    if (hits === 1) {
      await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ now: new Date().toISOString(), alerts: [] }) });
      return;
    }
    await route.fulfill({ status: 401, body: 'unauthorized' });
  });
  await page.locator('[data-popup-mode="all"]').click();
  await expect.poll(() => hits).toBe(1);
  expect(await heldLocks(page)).toBe(1);

  await poll(page); // 401: expired
  await expect.poll(() => heldLocks(page)).toBe(0);
  await poll(page);
  expect(hits).toBe(2); // and this tab does not poll again by itself
});

test('the test button survives a browser that cannot construct a Notification', async ({ page }) => {
  await page.addInitScript(() => {
    class ThrowingNotification {
      static permission = 'default';
      static requestPermission() {
        ThrowingNotification.permission = 'granted';
        return Promise.resolve('granted');
      }
      constructor() { throw new TypeError('Illegal constructor'); }
    }
    (window as any).Notification = ThrowingNotification;
  });
  const calls = await stubFeed(page, [[]]);
  await openAlerts(page);
  await page.locator('[data-popup-mode="mine"]').click();
  await expect.poll(() => calls.length).toBe(1);

  await page.locator('[data-popup-test]').click();
  await expect(page.locator('[data-popup-status]')).toHaveText('could not show a notification in this browser');
  await expect(page.locator('[data-popup-mode="mine"]')).toHaveAttribute('aria-pressed', 'true');
});
