import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { STATE_PATH, type E2EState } from './state';

const REPO_ROOT = path.resolve(__dirname, '..');
const SERVER_DIR = path.resolve(__dirname, '.server');
const SERVER_BIN = path.join(SERVER_DIR, 'kissops');
const DB_PATH = path.join(SERVER_DIR, 'e2e.db');

const ADMIN_EMAIL = 'admin@example.com';
const ADMIN_PASS = 'test-pass-12345';

let server: ChildProcess | undefined;

export default async function globalSetup(): Promise<void> {
  mkdirSync(SERVER_DIR, { recursive: true });

  // A real binary, not a test harness: the point of this layer is to exercise
  // what the browser sees from the thing we actually ship.
  execFileSync('go', ['build', '-o', SERVER_BIN, './cmd/kissops'], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
  });

  // Fresh database every run — the specs assert on counts and on "before"
  // snapshots, and a carried-over database makes those meaningless.
  for (const suffix of ['', '-wal', '-shm']) {
    rmSync(DB_PATH + suffix, { force: true });
  }

  // HTTP_ADDR=127.0.0.1:0 would bind a free port but the server never reports
  // it back, so the port has to be chosen here and passed in.
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;

  server = spawn(SERVER_BIN, [], {
    cwd: REPO_ROOT,
    stdio: ['ignore', 'inherit', 'inherit'],
    env: {
      ...process.env,
      // Names are verbatim from internal/app/config.go — only the debug bar
      // carries the KISSOPS_ prefix.
      DEPLOY_MODE: 'self_hosted',
      HTTP_ADDR: `127.0.0.1:${port}`,
      BASE_URL: url,
      SQLITE_PATH: DB_PATH,
      COOKIE_SECRET: 'e2e-cookie-secret-at-least-32-bytes-long',
      INIT_ADMIN_EMAIL: ADMIN_EMAIL,
      INIT_ADMIN_PASSWORD: ADMIN_PASS,
      KISSOPS_DEBUG_BAR: '1',
    },
  });
  server.on('exit', (code, signal) => {
    if (code !== 0 && code !== null) {
      console.error(`e2e: server exited early (code=${code} signal=${signal})`);
    }
  });
  killServerOnExit();

  // There is no /healthz; GET /login is the public page that proves the mux is
  // serving and the migrations + self-hosted bootstrap have finished.
  await waitFor(`${url}/login`, 10_000);

  const state = await seed(url);
  writeFileSync(STATE_PATH, JSON.stringify(state, null, 2));

  // Workers re-evaluate playwright.config.ts in their own process, so an env
  // var set here is what gives them the baseURL for this run's random port.
  process.env.KISSOPS_E2E_URL = url;
}

/** Ask the OS for a port, then hand it to the server. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const addr = probe.address();
      if (addr === null || typeof addr === 'string') {
        probe.close(() => reject(new Error('could not read a port from the probe socket')));
        return;
      }
      probe.close(() => resolve(addr.port));
    });
  });
}

async function waitFor(target: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(target);
      if (res.ok) return;
      last = `HTTP ${res.status}`;
    } catch (err) {
      last = String(err);
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`server never became ready at ${target} within ${timeoutMs}ms (last: ${last})`);
}

/**
 * Seeds the one project and two log lines the specs read.
 *
 * Everything goes through the product's own HTTP surface rather than the
 * database, so the seed is itself a check that the shipped binary boots into a
 * usable state.
 */
async function seed(url: string): Promise<E2EState> {
  const login = await postJSON(`${url}/api/v1/auth/login`, {
    email: ADMIN_EMAIL,
    password: ADMIN_PASS,
  });
  // The JSON login returns the signed session cookie in the body, not in a
  // Set-Cookie header.
  const cookie: string = login.signed_cookie;
  const authed = { Cookie: `sess=${cookie}` };

  const created = await postJSON(
    `${url}/api/v1/projects`,
    { name: 'e2e', slug: 'e2e' },
    authed,
  );
  const projectId: string = created.project.id;
  const token: string = created.token.token;

  // Two log lines, so the firehose has a baseline the tail spec can grow from.
  await expectStatus(
    fetch(`${url}/v1/logs/app`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        events: [
          { level: 'info', source: 'e2e', raw: 'e2e seed line one' },
          { level: 'error', source: 'e2e', raw: 'e2e seed line two' },
        ],
      }),
    }),
    202,
    'ingesting the seed log lines',
  );

  return { url, cookie, projectId, token };
}

async function postJSON(
  target: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<any> {
  const res = await fetch(target, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`POST ${target}: HTTP ${res.status} — ${await res.text()}`);
  }
  return res.json();
}

async function expectStatus(p: Promise<Response>, want: number, what: string): Promise<void> {
  const res = await p;
  if (res.status !== want) {
    throw new Error(`${what}: expected ${want}, got ${res.status} — ${await res.text()}`);
  }
}

/** The server is a child process; nothing else reaps it if the run is cut short. */
function killServerOnExit(): void {
  const stop = () => {
    if (server && server.exitCode === null) server.kill('SIGTERM');
  };
  process.on('exit', stop);
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, () => {
      stop();
      process.exit(1);
    });
  }
}
