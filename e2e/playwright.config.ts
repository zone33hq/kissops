import { defineConfig, devices } from '@playwright/test';
import { existsSync, readFileSync } from 'node:fs';

import { STATE_PATH } from './state';

/**
 * The server binds a random port each run, so the base URL is only known once
 * global setup has run. Workers re-evaluate this file in their own process and
 * inherit the env var global setup set; the state file is the fallback for any
 * reader that starts without it.
 */
function baseURL(): string | undefined {
  if (process.env.KISSOPS_E2E_URL) return process.env.KISSOPS_E2E_URL;
  if (existsSync(STATE_PATH)) return JSON.parse(readFileSync(STATE_PATH, 'utf8')).url;
  return undefined;
}

export default defineConfig({
  testDir: './tests',
  globalSetup: './global-setup.ts',
  // One server, one SQLite file, one shared firehose buffer: the specs read
  // each other's writes if they run at the same time.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  reporter: 'list',
  use: {
    baseURL: baseURL(),
    trace: 'retain-on-failure',
    screenshot: 'off',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
