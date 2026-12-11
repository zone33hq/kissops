import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * What global-setup.ts hands to the specs. The server picks a fresh port on
 * every run, so nothing here can be hard-coded.
 */
export type E2EState = {
  /** Base URL of the server global setup started, e.g. http://127.0.0.1:53412. */
  url: string;
  /** Value of the `sess` cookie. The JSON login returns it in the body, not Set-Cookie. */
  cookie: string;
  /** The project the seed data belongs to. */
  projectId: string;
  /** Project ingest token — Bearer auth for /v1/logs/{category}. */
  token: string;
};

export const STATE_PATH = path.resolve(__dirname, '.server', 'state.json');

export function readState(): E2EState {
  return JSON.parse(readFileSync(STATE_PATH, 'utf8')) as E2EState;
}
