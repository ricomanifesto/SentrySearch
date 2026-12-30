import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer as createHttpServer, type Server as HttpServer } from 'node:http';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import { chromium, type Browser, type Page } from 'playwright-core';

const REPO_ROOT = resolve('..');
const FRONTEND_ROOT = resolve('.');

function findFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Could not bind ephemeral port'));
        return;
      }
      const { port } = address;
      server.close(() => resolvePort(port));
    });
    server.on('error', reject);
  });
}

async function waitForServer(baseUrl: string, timeoutMs = 15000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${baseUrl}/`);
      if (response.ok) {
        return;
      }
    } catch {
      // Server still booting.
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 150));
  }
  throw new Error(`Offline FastAPI test server did not become ready at ${baseUrl}`);
}

let apiProcess: ChildProcess | null = null;
let uiServer: HttpServer | null = null;
let uiOrigin = '';
let apiBaseUrl = '';
let browser: Browser | null = null;
let harnessBundle = '';

before(async () => {
  const [port, uiPort] = await Promise.all([findFreePort(), findFreePort()]);
  apiBaseUrl = `http://127.0.0.1:${port}`;
  uiOrigin = `http://127.0.0.1:${uiPort}`;

  uiServer = createHttpServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><div id="root"></div>');
  });
  await new Promise<void>((resolveListen) => uiServer!.listen(uiPort, '127.0.0.1', resolveListen));

  const venvPython = resolve(REPO_ROOT, '.venv/bin/python');
  const pythonExecutable = process.env.PYTHON_BIN || (existsSync(venvPython) ? venvPython : 'python3');

  apiProcess = spawn(
    pythonExecutable,
    [resolve(REPO_ROOT, 'tests/offline_report_server.py'), String(port), uiOrigin],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        PYTHONPATH: REPO_ROOT,
        SENTRYSEARCH_EXECUTION_MODE: 'legacy',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  await waitForServer(apiBaseUrl);

  const harnessSource = `
    import { SentrySearchAPI, classifyRequestFailure, isAuthSessionAbortError } from './src/lib/api';
    import { createAuthSessionLifecycleSync } from './src/contexts/auth-context';
    import { getGenerationErrorMessage } from './src/lib/generation-errors';
    import {
      clearPendingGenerateSubmission,
      readPendingGenerateSubmission,
      submitGenerateReport,
    } from './src/lib/generate-submission-machine';
    import { LocalReportCache } from './src/lib/local-report-cache';

    let currentToken = 'token-a';
    let currentUserId = 'user-a';

    const fakeSupabase = {
      auth: {
        getSession: async () => ({
          data: {
            session: currentToken
              ? { access_token: currentToken, user: { id: currentUserId } }
              : null,
          },
        }),
      },
    };

    const replica = new LocalReportCache({ idbFactory: null });
    const apiClient = new SentrySearchAPI({
      supabaseFactory: () => fakeSupabase,
      replica,
    });
    const lifecycle = createAuthSessionLifecycleSync({ apiClient, replica });
    void lifecycle.handleUserChange('user-a');

    window.__harness = {
      async setSession(userId, token) {
        currentUserId = userId;
        currentToken = token;
        await lifecycle.handleUserChange(userId);
      },
      async directKeyedCreate(toolName, idempotencyKey) {
        return apiClient.createReport(
          { tool_name: toolName, analysis_type: 'comprehensive' },
          { idempotencyKey },
        );
      },
      async submit(toolName) {
        const request = { tool_name: toolName, analysis_type: 'comprehensive' };
        try {
          const result = await submitGenerateReport({
            userId: currentUserId,
            request,
            apiClient: {
              getActiveUserId: () => apiClient.getActiveUserId(),
              createReport: (req, opts) => apiClient.createReport(req, opts),
              lookupReportSubmission: (key) => apiClient.lookupReportSubmission(key),
            },
          });
          return { ok: true, result };
        } catch (error) {
          return {
            ok: false,
            errorName: error instanceof Error ? error.name : 'UnknownError',
            failureKind: classifyRequestFailure(error),
            isAuthAbort: isAuthSessionAbortError(error),
            message: getGenerationErrorMessage(error),
          };
        }
      },
      getPending(userId) {
        return readPendingGenerateSubmission(userId);
      },
      clearPending() {
        clearPendingGenerateSubmission();
      },
    };
  `;

  const built = await build({
    stdin: {
      contents: harnessSource,
      resolveDir: FRONTEND_ROOT,
      loader: 'tsx',
    },
    bundle: true,
    write: false,
    define: {
      'process.env.NODE_ENV': '"production"',
      'process.env.NEXT_PUBLIC_API_URL': JSON.stringify(apiBaseUrl),
      'process.env.NEXT_PUBLIC_SUPABASE_URL': '"https://offline.supabase.test"',
      'process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY': '"offline-anon-key"',
    },
  });
  harnessBundle = built.outputFiles[0].text;

  browser = await chromium.launch(
    process.env.CHROME_PATH
      ? { executablePath: process.env.CHROME_PATH }
      : { channel: 'chrome' },
  );
});

after(async () => {
  await browser?.close();
  if (uiServer) {
    await new Promise<void>((resolveClose) => uiServer?.close(() => resolveClose()));
  }
  if (apiProcess && apiProcess.exitCode === null) {
    apiProcess.kill('SIGTERM');
    await new Promise<void>((resolveExit) => {
      const timer = setTimeout(() => {
        apiProcess?.kill('SIGKILL');
        resolveExit();
      }, 3000);
      apiProcess?.once('exit', () => {
        clearTimeout(timer);
        resolveExit();
      });
    });
  }
});

async function openHarnessPage(): Promise<Page> {
  await fetch(`${apiBaseUrl}/_test/reset`, { method: 'POST' });
  const page = await browser!.newPage();
  page.setDefaultTimeout(15000);
  await page.goto(`${uiOrigin}/generate`);
  await page.addScriptTag({ content: harnessBundle });
  return page;
}

async function fetchServerState(): Promise<{
  report_ids: string[];
  reports_by_user: Record<string, string[]>;
  scheduled_jobs: Array<{ report_id: string; tool_name: string; user_id: string }>;
}> {
  const res = await fetch(`${apiBaseUrl}/_test/state`);
  assert.equal(res.ok, true);
  return res.json();
}

test('real browser authenticated submission does not self-cancel under delayed FastAPI response and same-user session refresh', async () => {
  const page = await openHarnessPage();

  await page.route(`${apiBaseUrl}/api/reports/idempotency/*`, async (route) => {
    if (route.request().method() === 'POST') {
      await route.continue({
        headers: { ...route.request().headers(), 'x-test-delay-ms': '450' },
      });
      return;
    }
    await route.continue();
  });

  const outcome = await page.evaluate(async () => {
    const win = window as unknown as {
      __harness: {
        setSession: (uid: string | null, token: string | null) => Promise<void>;
        submit: (tool: string) => Promise<{ ok: boolean; result?: { report_id: string; status: string } }>;
      };
    };
    const submitPromise = win.__harness.submit('Fictional ERP');
    await new Promise((r) => setTimeout(r, 120));
    await win.__harness.setSession('user-a', 'token-a');
    return submitPromise;
  });

  assert.equal(outcome.ok, true, `unexpected failure: ${JSON.stringify(outcome)}`);
  assert.ok(outcome.result?.report_id);
  const state = await fetchServerState();
  assert.equal(state.report_ids.length, 1);
  assert.equal(state.scheduled_jobs.length, 1);
  assert.equal(state.scheduled_jobs[0].report_id, outcome.result?.report_id);

  await page.close();
});

test('real browser recovers an interrupted POST reply via read-only lookup with ONE POST total and exercises direct keyed POST replay separately', async () => {
  const page = await openHarnessPage();

  let postCalls = 0;
  let blockFirstLookup = true;

  await page.route(`${apiBaseUrl}/api/reports/idempotency/*`, async (route) => {
    const method = route.request().method();
    if (method === 'POST') {
      postCalls += 1;
      if (postCalls === 1) {
        const upstream = await route.fetch();
        assert.equal(upstream.status(), 200);
        await route.abort('connectionreset');
        return;
      }
      await route.continue();
      return;
    }
    if (method === 'GET' && blockFirstLookup) {
      blockFirstLookup = false;
      await route.abort('failed');
      return;
    }
    await route.continue();
  });

  // 1. Initial submit commits server-side, drops reply, lookup offline -> UncertainSubmissionError
  const firstAttempt = await page.evaluate(async () => {
    const win = window as unknown as {
      __harness: {
        submit: (tool: string) => Promise<{
          ok: boolean;
          errorName?: string;
          message?: string;
        }>;
        getPending: (uid: string) => { idempotencyKey: string; payloadHash: string } | null;
      };
    };
    const res = await win.__harness.submit('Fictional ERP');
    return { res, pending: win.__harness.getPending('user-a') };
  });

  assert.equal(firstAttempt.res.ok, false);
  assert.equal(firstAttempt.res.errorName, 'UncertainSubmissionError');
  assert.match(firstAttempt.res.message ?? '', /check saved reports/i);
  assert.doesNotMatch(firstAttempt.res.message ?? '', /could not reach/i);
  assert.ok(firstAttempt.pending?.idempotencyKey);
  assert.match(firstAttempt.pending?.payloadHash ?? '', /^[0-9a-f]{64}$/);

  const afterDropState = await fetchServerState();
  assert.equal(afterDropState.report_ids.length, 1);
  assert.equal(afterDropState.scheduled_jobs.length, 1);
  const savedReportId = afterDropState.report_ids[0];

  // 2. Retry finds report via read-only lookup -> succeeds immediately with ONE POST total!
  const retryAttempt = await page.evaluate(async () => {
    const win = window as unknown as {
      __harness: {
        submit: (tool: string) => Promise<{
          ok: boolean;
          result?: { report_id: string; idempotency_replayed?: boolean };
        }>;
        getPending: (uid: string) => unknown;
      };
    };
    const res = await win.__harness.submit('Fictional ERP');
    return { res, pending: win.__harness.getPending('user-a') };
  });

  assert.equal(retryAttempt.res.ok, true, `unexpected retry failure: ${JSON.stringify(retryAttempt)}`);
  assert.equal(retryAttempt.res.result?.report_id, savedReportId);
  assert.equal(retryAttempt.res.result?.idempotency_replayed, true);
  assert.equal(retryAttempt.pending, null);
  assert.equal(postCalls, 1);

  // 3. Separately exercise direct backend keyed POST replay from browser -> same ID, 1 job
  const replayed = await page.evaluate(async (key: string) => {
    const win = window as unknown as {
      __harness: {
        directKeyedCreate: (
          tool: string,
          idempotencyKey: string,
        ) => Promise<{ report_id: string; idempotency_replayed?: boolean }>;
      };
    };
    return win.__harness.directKeyedCreate('Fictional ERP', key);
  }, firstAttempt.pending!.idempotencyKey);

  assert.equal(replayed.report_id, savedReportId);
  assert.equal(replayed.idempotency_replayed, true);
  assert.equal(postCalls, 2);

  const finalState = await fetchServerState();
  assert.equal(finalState.report_ids.length, 1);
  assert.equal(finalState.scheduled_jobs.length, 1);

  await page.close();
});

test('real browser aborts in-flight submission on account switch and isolates pending recovery per account', async () => {
  const page = await openHarnessPage();

  await page.route(`${apiBaseUrl}/api/reports/idempotency/*`, async (route) => {
    if (route.request().method() === 'POST') {
      await route.continue({
        headers: { ...route.request().headers(), 'x-test-delay-ms': '500' },
      });
      return;
    }
    await route.continue();
  });

  const switchedOutcome = await page.evaluate(async () => {
    const win = window as unknown as {
      __harness: {
        setSession: (uid: string | null, token: string | null) => Promise<void>;
        submit: (tool: string) => Promise<{
          ok: boolean;
          failureKind?: string;
          isAuthAbort?: boolean;
          message?: string;
          result?: { report_id: string };
        }>;
        getPending: (uid: string) => unknown;
      };
    };
    const pendingUserA = win.__harness.submit('Fictional ERP');
    await new Promise((r) => setTimeout(r, 80));
    await win.__harness.setSession('user-b', 'token-b');
    const abortedA = await pendingUserA;
    const stalePendingA = win.__harness.getPending('user-a');
    const createdB = await win.__harness.submit('Fictional ERP');
    return { abortedA, stalePendingA, createdB };
  });

  assert.equal(switchedOutcome.abortedA.ok, false);
  assert.equal(switchedOutcome.abortedA.isAuthAbort, true);
  assert.equal(switchedOutcome.abortedA.failureKind, 'auth_session_changed');
  assert.match(switchedOutcome.abortedA.message ?? '', /session changed/i);
  assert.equal(switchedOutcome.stalePendingA, null);
  assert.equal(
    switchedOutcome.createdB.ok,
    true,
    `unexpected user-b failure: ${JSON.stringify(switchedOutcome)}`,
  );
  assert.ok(switchedOutcome.createdB.result?.report_id);

  const state = await fetchServerState();
  assert.deepEqual(state.reports_by_user['user-b'], [switchedOutcome.createdB.result?.report_id]);

  await page.close();
});
