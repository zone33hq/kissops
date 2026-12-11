import { expect, test } from '@playwright/test';

import { readState } from '../state';

/**
 * The one thing an HTTP-level test cannot check: that htmx actually ran, and
 * that the fragment the server returned landed in the right slot without the
 * page navigating.
 *
 * The channels page is where the app does a real hx-get → innerHTML swap: the
 * kind tiles fetch /channels/new?kind=… into #channel-form. (The alerts list is
 * plain form POSTs with a redirect, so it has nothing in-place to observe.)
 */
test('picking a channel kind swaps the form in place, without a navigation', async ({
  page,
  context,
}) => {
  const st = readState();
  await context.addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);
  await page.goto('/channels');

  const slot = page.locator('#channel-form');
  await expect(slot).toBeEmpty();

  // A value on the window survives an htmx swap and does not survive a page
  // load, so it is the difference between the two.
  await page.evaluate(() => {
    (window as any).__e2eLoadMarker = 'first-load';
  });
  const urlBefore = page.url();

  const fragment = page.waitForResponse(
    (r) => r.url().includes('/channels/new?kind=webhook&preset=custom') && r.request().method() === 'GET',
  );
  await page.locator('button[hx-get="/channels/new?kind=webhook&preset=custom"]').click();
  await fragment;

  await expect(slot.locator('form[action="/channels"]')).toBeVisible();
  await expect(slot.locator('input[name="kind"]')).toHaveValue('webhook');

  expect(page.url()).toBe(urlBefore);
  expect(await page.evaluate(() => (window as any).__e2eLoadMarker)).toBe('first-load');
});
