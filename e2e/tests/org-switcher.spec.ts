import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { expect, test } from '@playwright/test';

const REPO_ROOT = path.resolve(__dirname, '../..');
const SERVER_BIN = path.resolve(__dirname, '../.server/kissops'); // built by global-setup.ts already
const PG_URL = process.env.KISSOPS_TEST_PG_URL;

test.skip(!PG_URL, 'set KISSOPS_TEST_PG_URL (make pg-up) to exercise the SaaS org switcher');

/**
 * Runs one DDL statement as the Postgres superuser. Tries a local `psql`
 * first (what a real dev machine or CI image has); falls back to `docker
 * exec` into whichever container publishes KISSOPS_TEST_PG_URL's port —
 * `make pg-up`'s compose project name varies by directory, so the container
 * is found by port, not by name — for a sandbox that only has Docker.
 */
function pgDDL(sql: string): void {
  try {
    execFileSync('psql', [PG_URL!, '-v', 'ON_ERROR_STOP=1', '-c', sql], { stdio: 'inherit' });
    return;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
  const parsed = new URL(PG_URL!);
  const containerId = execFileSync('docker', ['ps', '--filter', `publish=${parsed.port || '5432'}`, '--format', '{{.ID}}'])
    .toString().trim().split('\n')[0];
  if (!containerId) throw new Error(`no local psql and no Docker container publishes port ${parsed.port}`);
  const dbName = parsed.pathname.replace(/^\//, '') || 'postgres';
  execFileSync('docker', ['exec', containerId, 'psql', '-U', parsed.username || 'postgres', '-d', dbName,
    '-v', 'ON_ERROR_STOP=1', '-c', sql], { stdio: 'inherit' });
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const addr = probe.address();
      probe.close(() => (addr && typeof addr === 'object' ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

async function waitFor(url: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${url} did not come up within ${timeoutMs}ms`);
}

let server: ChildProcess | undefined;
let baseURL = '';
let schema = '';
let role = '';

test.beforeAll(async () => {
  mkdirSync(path.dirname(SERVER_BIN), { recursive: true });
  execFileSync('go', ['build', '-o', SERVER_BIN, './cmd/kissops'], { cwd: REPO_ROOT, stdio: 'inherit' });

  // Mirror internal/apptest/postgres.go: migrate as the base (superuser)
  // role first (this is also what creates the kissops_app role), then a
  // scoped NOBYPASSRLS login role the app pool connects as, distinct from
  // the admin pool — DEPLOY_MODE=saas refuses a config where both name the
  // same role.
  schema = `e2e_orgswitch_${Date.now()}`;
  role = `${schema}_app`;
  const adminURL = `${PG_URL}${PG_URL!.includes('?') ? '&' : '?'}search_path=${schema}`;
  pgDDL(`CREATE SCHEMA ${schema}`);

  // One throwaway boot with NoMigrate off, self_hosted, just to run the
  // migrations and create kissops_app — killed immediately after.
  //
  // Same INIT_ADMIN_EMAIL as the real boot below, deliberately: bootstrap.go's
  // SelfHostedBootstrap is a no-op once org "self" exists (idempotent, keyed
  // on the org, not the email), so whichever admin this throwaway boot
  // creates is the one that survives into the real saas-mode server — a
  // different email here would silently leave "admin@example.com" without a
  // password and the login step below would 401.
  const migratePort = await freePort();
  const migrate = spawn(SERVER_BIN, [], {
    cwd: REPO_ROOT,
    env: { ...process.env, DEPLOY_MODE: 'self_hosted', KISSOPS_BACKEND: 'postgres', KISSOPS_PG_URL: adminURL,
      HTTP_ADDR: `127.0.0.1:${migratePort}`, BASE_URL: `http://127.0.0.1:${migratePort}`,
      COOKIE_SECRET: 'e2e-cookie-secret-at-least-32-bytes-long',
      INIT_ADMIN_EMAIL: 'admin@example.com', INIT_ADMIN_PASSWORD: 'test-pass-12345' },
    stdio: 'ignore',
  });
  await waitFor(`http://127.0.0.1:${migratePort}/login`, 15_000);
  migrate.kill();

  pgDDL(`DROP ROLE IF EXISTS ${role}; CREATE ROLE ${role} LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT; GRANT kissops_app TO ${role};`);

  const appURL = new URL(PG_URL!);
  appURL.username = role;
  appURL.password = 'test';
  appURL.search = `search_path=${schema}`;

  const port = await freePort();
  baseURL = `http://127.0.0.1:${port}`;
  server = spawn(SERVER_BIN, [], {
    cwd: REPO_ROOT,
    stdio: ['ignore', 'inherit', 'inherit'],
    env: {
      ...process.env,
      DEPLOY_MODE: 'saas',
      KISSOPS_BACKEND: 'postgres',
      KISSOPS_PG_URL: appURL.toString(),
      KISSOPS_PG_ADMIN_URL: adminURL,
      HTTP_ADDR: `127.0.0.1:${port}`,
      BASE_URL: baseURL,
      COOKIE_SECRET: 'e2e-cookie-secret-at-least-32-bytes-long',
      INIT_ADMIN_EMAIL: 'admin@example.com',
      INIT_ADMIN_PASSWORD: 'test-pass-12345',
    },
  });
  await waitFor(`${baseURL}/login`, 15_000);
});

test.afterAll(async () => {
  server?.kill();
  // Best-effort: this instance is shared across sessions (`make pg-up`,
  // "reuse it, don't tear it down"), so leave it as clean as it was found —
  // schema/role names are unique per run (Date.now()-keyed) and never
  // collide, but would otherwise accumulate indefinitely.
  if (schema) {
    try {
      pgDDL(`DROP SCHEMA IF EXISTS ${schema} CASCADE; DROP ROLE IF EXISTS ${role};`);
    } catch {
      /* cleanup is a courtesy, not a test requirement */
    }
  }
});

// Generous relative to Playwright's 30s per-test default: this test drives a
// real server (login, create-org, two full navigations) twice, once per
// viewport, and is still well inside the suite's own --global-timeout.
test.setTimeout(90_000);

test('SaaS chrome: before (single-org dropdown) and after (two orgs, dropdown, new org)', async ({ browser }) => {
  for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) {
    const context = await browser.newContext({ baseURL, viewport });
    const page = await context.newPage();
    await page.goto('/login');
    // Scoped to the password-login form: the magic-link form below it also
    // has a name=email input, so an unscoped selector is a strict-mode
    // violation (matches two elements).
    const loginForm = page.locator('form[action="/login"]');
    await loginForm.locator('input[name=email]').fill('admin@example.com');
    await loginForm.locator('input[name=password]').fill('test-pass-12345');
    await loginForm.locator('button[type=submit]').click();
    await page.waitForURL('**/');

    // The org switcher is the one details.dropdown holding the "+ New
    // organization" link — scoping on that rather than on org names or count
    // keeps the locator valid whether one org or several are listed, and
    // distinct from the header's other dropdowns (projects, mobile menu,
    // settings).
    const orgSwitcher = page.locator('header details.dropdown').filter({ has: page.locator('a[href="/orgs/new"]') });

    // Before: SaaS gates the switcher on deploy mode, not on org count (O2),
    // so it already renders here — with at least the bootstrap org. Both
    // viewports share this one server (a fresh one per viewport would cost
    // another migrate-then-boot round trip for no real gain), so by the
    // second iteration the admin already owns the first iteration's org too
    // — the row count is asserted relative to this iteration's own count,
    // not to a hardcoded "one org", so that's expected rather than a bug.
    const orgRows = orgSwitcher.locator('form[action="/orgs/switch"]');
    await expect(orgSwitcher).toHaveCount(1);
    const beforeCount = await orgRows.count();
    expect(beforeCount).toBeGreaterThanOrEqual(1);
    await page.screenshot({ path: `test-results/org-switcher-before-${viewport.width}.png` });

    // Create a second org through the real UI, named for this viewport so
    // each iteration's own org is unambiguous in the switcher. Scoped to the
    // page's own form: an unscoped button[type=submit] also matches the
    // header's Logout button and each org switcher row's own submit button,
    // and — being hidden inside a closed <details> — the switcher one sorts
    // first in the DOM and silently eats the click otherwise.
    const orgName = `Playwright Co ${viewport.width}`;
    await page.goto('/orgs/new');
    const newOrgForm = page.locator('form[action="/orgs"]');
    await newOrgForm.locator('input[name=name]').fill(orgName);
    await newOrgForm.locator('button[type=submit]').click();
    await page.waitForURL('**/projects/new?welcome=1');
    await expect(page.getByText('Welcome to your new organisation')).toBeVisible();

    // After: back on "/", the switcher now shows the new org and a dropdown
    // with every org plus "+ New organization".
    await page.goto('/');
    const summary = orgSwitcher.locator('summary', { hasText: orgName });
    await expect(summary).toBeVisible();
    await summary.click();
    await expect(orgRows).toHaveCount(beforeCount + 1);
    await expect(orgSwitcher.getByRole('link', { name: '+ New organization' })).toBeVisible();
    const widths = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(widths.scroll).toBeLessThanOrEqual(widths.client);
    await page.screenshot({ path: `test-results/org-switcher-after-${viewport.width}.png` });

    await context.close();
  }
});
