import { expect, test } from '@playwright/test';

import { readState } from '../state';

/**
 * The debug bar cannot be checked from a single HTTP response: the page's own
 * HTML carries an empty #debugbar, and the badge only exists after htmx fetches
 * /debug/last with the page's path once the request that produced it has
 * finished and been captured.
 */
test('the debug bar reports the query count for the page that rendered', async ({
  page,
  context,
}) => {
  const st = readState();
  await context.addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);
  await page.goto('/projects');

  const badge = page.locator('#debugbar .debugbar-badge');
  await expect(badge).toBeVisible();

  // "<n> q · <ms> ms" — a rendered page always runs at least one query, so a
  // leading zero would mean the badge is reporting something other than this
  // page's capture.
  await expect(badge).toHaveText(/[1-9]\d* q · \d+ ms/);
  await expect(badge).toHaveAttribute('href', /^\/debug\/requests\/.+/);
});
