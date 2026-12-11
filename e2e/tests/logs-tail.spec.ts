import { expect, test } from '@playwright/test';

import { readState } from '../state';

/**
 * The firehose is a 2-second htmx poll into an in-memory buffer. An HTTP test
 * can prove /logs/tail returns the row; only a browser proves the open page
 * goes and gets it on its own and prepends it, with no navigation.
 */
test('a log line ingested after page load appears in the open firehose', async ({
  page,
  context,
  request,
}) => {
  const st = readState();
  await context.addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);
  await page.goto(`/logs?project=${st.projectId}`);

  const rows = page.locator('#logs-tail > div');
  const before = await rows.count();
  expect(before).toBeGreaterThan(0); // the two seeded lines

  await page.evaluate(() => {
    (window as any).__e2eLoadMarker = 'first-load';
  });
  const urlBefore = page.url();

  const marker = `e2e-tail-${Date.now()}`;
  const ingested = await request.post('/v1/logs/app', {
    headers: { Authorization: `Bearer ${st.token}` },
    data: { events: [{ level: 'warning', source: 'e2e', raw: `${marker} arrived through the firehose` }] },
  });
  expect(ingested.status()).toBe(202);

  // Two poll intervals plus room for a slow machine.
  await expect(page.locator('#logs-tail').getByText(marker).first()).toBeVisible({
    timeout: 8_000,
  });
  expect(await rows.count()).toBeGreaterThan(before);

  expect(page.url()).toBe(urlBefore);
  expect(await page.evaluate(() => (window as any).__e2eLoadMarker)).toBe('first-load');
});
