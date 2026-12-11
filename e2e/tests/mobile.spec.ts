import { expect, test } from '@playwright/test';

import { readState } from '../state';

test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });

test('phone width: no horizontal scroll and the nav collapses into a menu', async ({ page, context }) => {
  const st = readState();
  await context.addCookies([{ name: 'sess', value: st.cookie, url: st.url }]);

  for (const path of ['/', `/errors?project=${st.projectId}`, `/monitors?project=${st.projectId}`, '/alerts']) {
    await page.goto(path);
    const widths = await page.evaluate(() => ({
      scroll: document.documentElement.scrollWidth,
      client: document.documentElement.clientWidth,
    }));
    expect(widths.scroll, `${path} overflows`).toBeLessThanOrEqual(widths.client);
  }

  await page.goto('/');
  await expect(page.locator('header nav')).toBeHidden();
  await page.locator('header details.mobile-menu summary').click();
  await expect(page.locator('header details.mobile-menu a[href="/errors"]')).toBeVisible();
});
