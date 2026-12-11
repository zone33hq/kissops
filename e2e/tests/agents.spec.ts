import { mkdirSync } from 'node:fs';
import path from 'node:path';

import { expect, test, type Page } from '@playwright/test';

import { readState } from '../state';

/** Review screenshots land here, gitignored with the rest of test-results. */
const SHOTS = path.resolve(__dirname, '..', 'test-results', 'agents');

/** Shoots the page at 1280 and 400 px wide, failing on horizontal page overflow. */
async function shoot(page: Page, name: string): Promise<void> {
  for (const width of [1280, 400]) {
    await page.setViewportSize({ width, height: 900 });
    const widths = await page.evaluate(() => ({
      scroll: document.documentElement.scrollWidth,
      client: document.documentElement.clientWidth,
    }));
    expect(widths.scroll, `${name} overflows at ${width}px`).toBeLessThanOrEqual(widths.client);
    await page.screenshot({ path: path.join(SHOTS, `${name}-${width}.png`), fullPage: true });
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}

test('settings → agents: preview, token once, list, activity', async ({ page, context }) => {
  test.setTimeout(120_000);
  const st = readState();
  mkdirSync(SHOTS, { recursive: true });
  await context.addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);

  // An error and a log line carrying an email, so the preview has personal
  // data to pseudonymize.
  const stored = await fetch(`${st.url}/api/1/store/`, {
    method: 'POST',
    headers: { 'X-Sentry-Auth': `Sentry sentry_key=${st.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      event_id: 'a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9',
      timestamp: new Date().toISOString(),
      level: 'error',
      platform: 'python',
      message: 'charge failed for alice.martin@example.com',
      exception: { values: [{ type: 'CardDeclined', value: 'declined', stacktrace: { frames: [{ function: 'charge', filename: 'billing.py', lineno: 12, in_app: true }] } }] },
      user: { email: 'alice.martin@example.com', ip_address: '203.0.113.7' },
    }),
  });
  expect(stored.ok, `store: HTTP ${stored.status}`).toBeTruthy();
  const logs = await fetch(`${st.url}/v1/logs/app`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${st.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ events: [{ level: 'info', source: 'web', raw: 'login ok for alice.martin@example.com' }] }),
  });
  expect(logs.status).toBe(202);

  await page.goto('/settings/agents/new');
  await page.getByLabel('Name', { exact: true }).fill('laptop-claude');
  await page.locator(`input[name="project_id"][value="${st.projectId}"]`).check();
  const preview = page.locator('#agent-preview');
  await expect(async () => {
    await page.getByRole('button', { name: 'Preview what this key sees' }).click();
    await expect(preview).toContainText('‹email:', { timeout: 1_000 });
  }).toPass({ timeout: 15_000 });
  await shoot(page, 'create-preview');

  await page.getByRole('button', { name: 'Create key' }).click();
  const token = ((await page.locator('#agent-token').textContent()) ?? '').trim();
  expect(token).toMatch(/^kagt_[A-Za-z0-9_-]{32}$/);
  await shoot(page, 'created');

  // One agent call, so the activity page has a row to expand.
  const whoami = await fetch(`${st.url}/api/v1/agent/whoami`, {
    headers: { Authorization: `Bearer ${token}`, 'X-KissOPS-Tool': 'kissops_whoami', 'X-KissOPS-Client': 'playwright/1.47' },
  });
  expect(whoami.status).toBe(200);

  await page.goto('/settings/agents');
  const row = page.locator('tr[data-key]').filter({ hasText: 'laptop-claude' });
  await expect(row).toBeVisible();
  await shoot(page, 'list');

  await row.getByRole('link', { name: 'Activity' }).click();
  await page.getByRole('button', { name: 'Details' }).first().click();
  await expect(page.getByText('Pseudonymized output')).toBeVisible();
  await shoot(page, 'activity');
});
