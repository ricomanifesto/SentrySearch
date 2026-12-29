import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import { chromium, type Browser, type Page, type Route } from 'playwright-core';
import type { AnalystDispositionEvent, ReportDetail } from '../src/lib/api-contracts';
import { deriveJudgmentEventId, isJudgmentRefusal } from '../src/lib/judgment-attempt';
import { briefingFixture } from './briefing-fixture';

const ORIGIN = 'https://workspace.test';
const READER = '3f0c7a52-6c1e-4a53-9a0e-0d3a4f1b2c55';
const OTHER_READER = 'b1d5e7a0-2f43-4c8e-8a77-51c0f6e2d901';
const REPORT_ID = '0b9f6a1e-54c2-4b7d-9e35-7f1a2c3d4e5f';
const OTHER_REPORT_ID = '6e2d1c0b-9a87-4f65-8e43-2b1a0c9d8e7f';
const NOTE = 'Name the retention owner.';
const REFUSED = 'The judgment was not recorded. The existing audit history is unchanged.';
const UNCONFIRMED = 'The page could not confirm whether the judgment was recorded. Check any judgment history below before you record it again.';
const REFUSED_AFTER_UNCONFIRMED = 'This attempt was not recorded, and an earlier one could not be confirmed. Check any judgment history below before you record it again.';

let browser: Browser;
let script: string;

declare global {
  interface Window {
    openReport: (id: string) => void;
    alertCount: number;
    sawUnavailable: boolean;
  }
}

before(async () => {
  // The real providers, auth client, API client and page. Only the router and the network are replaced.
  const bundle = await build({
    stdin: {
      resolveDir: '.',
      loader: 'tsx',
      contents: `
        import { useState } from 'react';
        import { createRoot } from 'react-dom/client';
        import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
        import { PathParamsContext, PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
        import { Providers } from './src/lib/providers';
        import { Navigation } from './src/components/layout/navigation';
        import ReportDetailPage from './src/app/reports/[id]/page';

        window.alertCount = 0;
        window.sawUnavailable = false;
        new MutationObserver((changes) => {
          window.sawUnavailable ||= document.body.innerText.includes('Report record unavailable');
          for (const { addedNodes } of changes) for (const node of addedNodes) {
            if (node.nodeType === 1 && node.matches('[role="alert"]')) window.alertCount++;
          }
        }).observe(document, { childList: true, subtree: true });
        const router = { back() {}, forward() {}, refresh() {}, push() {}, prefetch() {}, replace() {} };
        const search = new URLSearchParams();
        function Workspace() {
          const [id, setId] = useState('${REPORT_ID}');
          window.openReport = setId;
          return (
            <PathnameContext.Provider value={'/reports/' + id}>
              <Navigation />
              <PathParamsContext.Provider value={{ id }}><ReportDetailPage /></PathParamsContext.Provider>
            </PathnameContext.Provider>
          );
        }
        createRoot(document.getElementById('root')).render(
          <AppRouterContext.Provider value={router}>
            <SearchParamsContext.Provider value={search}><Providers><Workspace /></Providers></SearchParamsContext.Provider>
          </AppRouterContext.Provider>,
        );
      `,
    },
    bundle: true,
    jsx: 'automatic',
    write: false,
    define: {
      'process.env': '{}',
      'process.env.NODE_ENV': '"production"',
      'process.env.NEXT_PUBLIC_API_URL': JSON.stringify(ORIGIN),
      'process.env.NEXT_PUBLIC_SUPABASE_URL': JSON.stringify(ORIGIN),
      'process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY': '"test"',
    },
  });
  script = bundle.outputFiles[0].text;
  browser = await chromium.launch({
    ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' }),
    args: ['--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND'],
  });
});

after(async () => browser?.close());

const base64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function sessionFor(id: string) {
  const expires_at = Math.floor(Date.now() / 1000) + 36000;
  const access_token = `${base64url({ alg: 'HS256', typ: 'JWT' })}.${base64url({ sub: id, exp: expires_at })}.test`;
  return { access_token, token_type: 'bearer', expires_in: 36000, expires_at, refresh_token: 'test', user: { id, email: `${id}@example.test` } };
}

const cookieFor = (session: unknown) => (
  { name: 'sb-workspace-auth-token', value: `base64-${base64url(session)}`, url: ORIGIN }
);

/** The event ID that src/domain/report_idempotency.py derives. */
function savedEventId(report: string, reviewer: string, key: string) {
  const bytes = createHash('sha1')
    .update(Buffer.from('7f3e2c1a4b8d59e09a1c6d2f8e0b5c4a', 'hex'))
    .update(`${report}\0${reviewer}\0${key}`)
    .digest()
    .subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  return bytes.toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

type Outcome = 'answered' | 'saved, answer lost' | 'lost before the server' | 'saved, then 500' | 'refused' | 'held';

/** Opens the report against a stub that keeps judgments the way the API does. */
async function openReport() {
  const context = await browser.newContext();
  const session = sessionFor(READER);
  await context.addCookies([cookieFor(session)]);
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errors: Error[] = [];
  page.on('pageerror', (error) => errors.push(error));
  const api = {
    outcomes: [] as Outcome[],
    keys: [] as string[],
    saved: [] as AnalystDispositionEvent[],
    held: [] as Route[],
    readsFail: false,
    readsToHold: 0,
    heldReads: [] as Array<() => Promise<void>>,
    attempts: 1,
    reads: 0,
  };
  await context.route('**/*', async (route) => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (request.isNavigationRequest()) {
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' });
    }
    if (pathname === '/auth/v1/logout') return route.fulfill({ status: 500, json: { message: 'unavailable' } });
    if (pathname.startsWith('/auth/v1/')) return route.fulfill({ json: session.user });
    const [, , , report, action] = pathname.split('/');
    if (!report) return route.fulfill({ status: 204 });
    if (action !== 'dispositions') {
      api.reads++;
      if (api.readsFail) return route.fulfill({ status: 404, json: { detail: 'Not found' } });
      const held = api.readsToHold > 0;
      if (held) api.readsToHold--;
      // A held read answers late, with the history from before the judgment was saved.
      const history = report === REPORT_ID && !held
        ? api.saved.map((event) => ({ ...event, is_current: event.evaluation_attempt === api.attempts }))
        : [];
      const current = history.findLast((event) => event.is_current) ?? null;
      const detail: ReportDetail = {
        ...briefingFixture(),
        id: report,
        tool_name: `Report ${report.slice(0, 4)}`,
        evaluation_status: 'completed',
        evaluation_verdict: 'pass',
        evaluation_attempts: api.attempts,
        review_status: 'reviewable',
        eligible_for_judgment: true,
        analyst_disposition: current?.disposition ?? 'unreviewed',
        current_disposition: current,
        disposition_history: history,
      };
      // The browser may already have dropped a held read.
      if (held) return void api.heldReads.push(() => route.fulfill({ json: detail }).catch(() => undefined));
      return route.fulfill({ json: detail });
    }
    const outcome = api.outcomes.shift() ?? 'answered';
    const key = request.headers()['idempotency-key'];
    api.keys.push(key);
    if (outcome === 'refused') return route.fulfill({ status: 409, json: { detail: 'Not eligible' } });
    if (outcome === 'lost before the server') return route.abort('connectionreset');
    const { disposition, note } = request.postDataJSON();
    const { sub } = JSON.parse(Buffer.from(request.headers().authorization.split('.')[1], 'base64url').toString());
    const id = savedEventId(report, sub, key);
    let event = api.saved.find((candidate) => candidate.id === id);
    if (event && (event.disposition !== disposition || event.note !== note)) {
      return route.fulfill({ status: 409, json: { detail: 'Key already used' } });
    }
    if (!event) {
      event = { id, disposition, note, evaluation_attempt: api.attempts, created_at: '2026-07-17T10:00:00Z', is_current: true };
      api.saved.push(event);
    }
    if (outcome === 'held') return void api.held.push(route);
    if (outcome === 'saved, answer lost') return route.abort('connectionreset');
    if (outcome === 'saved, then 500') return route.fulfill({ status: 500, json: { detail: 'Failed' } });
    return route.fulfill({ json: event });
  });
  await page.goto(ORIGIN);
  await page.addScriptTag({ content: script });
  await page.getByRole('radio', { name: /Needs revision/ }).waitFor();
  return { context, page, api, errors };
}

async function choose(page: Page, choice = /Needs revision/, note = NOTE) {
  await page.getByRole('radio', { name: choice }).check();
  await page.getByRole('textbox', { name: /note/i }).fill(note);
}

async function until(condition: () => boolean) {
  const deadline = Date.now() + 10000;
  while (!condition()) {
    assert.ok(Date.now() < deadline, `Timed out waiting for ${condition}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

async function record(page: Page, api: { keys: string[] }) {
  const sent = api.keys.length;
  await page.getByRole('button', { name: 'Record judgment' }).click();
  await until(() => api.keys.length > sent);
}

const message = (page: Page) => page.locator('[data-contract="Report.AnalystDisposition.v1"] [role="alert"]');
const history = (page: Page, count: number) => page.getByText(`Judgment history · ${count}`);

async function assertMessage(page: Page, expected: string) {
  await message(page).waitFor();
  assert.equal((await message(page).innerText()).trim(), expected);
}

test('the page works out the ID that the API gives a judgment', async () => {
  // The API's own test checks the same values.
  assert.equal(
    await deriveJudgmentEventId(REPORT_ID, READER, 'disp-idem-key-0123456789'),
    '94d33512-a8a6-5426-8b5c-9c38db7eb77d',
  );
});

test('only an answer that rules out a save counts as a refusal', () => {
  for (const status of [401, 404, 409, 422]) assert.ok(isJudgmentRefusal({ response: { status } }), `${status}`);
  for (const status of [408, 500, 502, 504]) assert.ok(!isJudgmentRefusal({ response: { status } }), `${status}`);
  for (const code of ['ECONNABORTED', 'ERR_NETWORK', 'ERR_CANCELED']) assert.ok(!isJudgmentRefusal({ code }), code);
});

for (const outcome of ['saved, answer lost', 'saved, then 500'] as const) {
  test(`a judgment ${outcome} is shown as saved once the report is read again`, async () => {
    const { context, page, api, errors } = await openReport();
    api.outcomes = [outcome];
    await choose(page);
    await record(page, api);
    await history(page, 1).waitFor();
    await page.waitForTimeout(200);
    assert.equal(await message(page).count(), 0);
    assert.equal(api.keys.length, 1, 'nothing is sent again without the reader');

    // Recording it again now is a new judgment.
    await choose(page);
    await record(page, api);
    await history(page, 2).waitFor();
    assert.notEqual(api.keys[1], api.keys[0]);
    assert.deepEqual(errors, []);
    await context.close();
  });

  test(`a judgment ${outcome} is recorded once when it is tried again`, async () => {
    const { context, page, api, errors } = await openReport();
    api.outcomes = [outcome];
    api.readsFail = true;
    await choose(page);
    await record(page, api);
    await assertMessage(page, UNCONFIRMED);
    await page.waitForTimeout(200);
    assert.equal(api.keys.length, 1);
    assert.equal(await page.getByRole('textbox', { name: /note/i }).inputValue(), NOTE);

    await until(() => api.reads === 2);
    api.readsFail = false;
    await record(page, api);
    await history(page, 1).waitFor();
    assert.equal(api.saved.length, 1, 'no duplicate is saved');
    assert.equal(api.keys[1], api.keys[0]);
    assert.equal(await message(page).count(), 0);
    assert.deepEqual(errors, []);
    await context.close();
  });
}

test('only the exact judgment clears the message, not one that reads the same', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['lost before the server'];
  api.saved.push({
    id: savedEventId(REPORT_ID, OTHER_READER, 'disp-another-reader-key'),
    disposition: 'needs_revision',
    note: NOTE,
    evaluation_attempt: 1,
    created_at: '2026-07-17T10:00:00Z',
    is_current: true,
  });
  await choose(page);
  await record(page, api);
  await history(page, 1).waitFor();
  await assertMessage(page, UNCONFIRMED);
  await choose(page);
  await record(page, api);
  await history(page, 2).waitFor();
  assert.equal(api.keys[1], api.keys[0]);
  assert.equal(await message(page).count(), 0);
  await context.close();
});

test('a refusal says that the judgment was not recorded, and the next try is a new one', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['refused', 'refused'];
  await choose(page);
  await record(page, api);
  await assertMessage(page, REFUSED);
  await record(page, api);
  await page.waitForFunction(() => window.alertCount === 2);
  assert.notEqual(api.keys[1], api.keys[0]);
  assert.equal(api.saved.length, 0);
  await context.close();
});

test('a refusal after an unconfirmed judgment does not claim that nothing was saved', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['saved, answer lost', 'refused', 'refused', 'answered'];
  api.readsFail = true;
  await choose(page);
  await record(page, api);
  await assertMessage(page, UNCONFIRMED);
  // Opening the report is the first read, and each try adds one.
  await until(() => api.reads === 2);
  await record(page, api);
  await assertMessage(page, REFUSED_AFTER_UNCONFIRMED);
  await until(() => api.reads === 3);
  await choose(page, /Reject/);
  await record(page, api);
  await assertMessage(page, REFUSED_AFTER_UNCONFIRMED);
  await until(() => api.reads === 4);
  api.readsFail = false;
  await choose(page);
  await record(page, api);
  await history(page, 1).waitFor();
  assert.deepEqual(api.keys.map((key) => api.keys.indexOf(key)), [0, 0, 2, 0]);
  await context.close();
});

test('a refused retry gives way to the saved judgment once the report is read again', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['saved, answer lost', 'refused'];
  api.readsFail = true;
  await choose(page);
  await record(page, api);
  await assertMessage(page, UNCONFIRMED);
  await until(() => api.reads === 2);
  api.readsFail = false;
  await record(page, api);
  await history(page, 1).waitFor();
  await page.waitForTimeout(200);
  assert.equal(await message(page).count(), 0);
  assert.equal(api.saved.length, 1);
  await context.close();
});

/** Answers the held read late and checks that the saved judgment stays on the page. */
async function assertLateReadChangesNothing(page: Page, api: Awaited<ReturnType<typeof openReport>>['api']) {
  await history(page, 1).waitFor();
  await api.heldReads[0]();
  await page.waitForTimeout(300);
  assert.ok(await history(page, 1).isVisible(), 'the saved judgment stays on the page');
  assert.equal(api.saved.length, 1);
  assert.equal(await message(page).count(), 0);
}

test('a read that started before a retry was saved does not remove the saved judgment', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['lost before the server'];
  api.readsToHold = 1;
  await choose(page);
  await record(page, api);
  await assertMessage(page, UNCONFIRMED);
  await until(() => api.heldReads.length === 1);
  await record(page, api);
  await assertLateReadChangesNothing(page, api);
  await context.close();
});

test('a read that a failed sign-out started does not remove a judgment saved since', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['held'];
  api.readsToHold = 1;
  await choose(page);
  const button = await page.getByRole('button', { name: 'Record judgment' }).elementHandle();
  await page.getByRole('button', { name: 'Sign out' }).evaluate((signOut, other) => {
    (signOut as HTMLElement).click();
    (other as HTMLElement).click();
  }, button);
  await until(() => api.held.length === 1 && api.heldReads.length === 1);
  await api.held[0].fulfill({ json: api.saved[0] });
  await assertLateReadChangesNothing(page, api);
  assert.equal(await page.evaluate(() => window.sawUnavailable), false);
  await context.close();
});

for (const [change, choice, note] of [
  ['choice', /Reject/, NOTE],
  ['note', /Needs revision/, `${NOTE} And the period.`],
] as const) {
  test(`a changed ${change} after an unconfirmed judgment is a new judgment`, async () => {
    const { context, page, api } = await openReport();
    api.outcomes = ['lost before the server'];
    await choose(page);
    await record(page, api);
    await assertMessage(page, UNCONFIRMED);
    await choose(page, choice, note);
    await record(page, api);
    await history(page, 1).waitFor();
    assert.notEqual(api.keys[1], api.keys[0]);
    assert.equal(await message(page).count(), 0);
    await context.close();
  });
}

test('a new evaluation after an unconfirmed judgment needs a new judgment', async () => {
  const { context, page, api } = await openReport();
  api.outcomes = ['lost before the server'];
  api.attempts = 2;
  await choose(page);
  await record(page, api);
  await page.getByText('Applies to evaluation 2.').waitFor();
  await choose(page);
  await record(page, api);
  await history(page, 1).waitFor();
  assert.notEqual(api.keys[1], api.keys[0]);
  await context.close();
});

test('a judgment stopped by a sign-out that fails is shown as saved, or recorded once when tried again', async () => {
  for (const saved of [true, false]) {
    const { context, page, api } = await openReport();
    api.outcomes = ['held'];
    await choose(page);
    await record(page, api);
    if (!saved) api.saved.length = 0;
    await page.getByRole('button', { name: 'Sign out' }).click();
    if (saved) {
      await history(page, 1).waitFor();
      await page.waitForTimeout(200);
      assert.equal(await message(page).count(), 0);
    } else {
      await assertMessage(page, UNCONFIRMED);
      await choose(page);
      await record(page, api);
      await history(page, 1).waitFor();
      assert.equal(api.keys[1], api.keys[0]);
      assert.equal(await message(page).count(), 0);
    }
    assert.equal(api.saved.length, 1);
    await context.close();
  }
});

test('an unconfirmed judgment stays with its report and its account', async () => {
  const { context, page, api } = await openReport();
  const assertClean = async () => {
    assert.equal(await message(page).count(), 0);
    assert.equal(await page.getByRole('radio', { checked: true }).count(), 0);
    assert.equal(await page.getByRole('textbox', { name: /note/i }).inputValue(), '');
  };
  api.outcomes = ['lost before the server', 'lost before the server'];
  await choose(page);
  await record(page, api);
  await assertMessage(page, UNCONFIRMED);

  await page.evaluate((id) => window.openReport(id), OTHER_REPORT_ID);
  await page.getByRole('heading', { name: `Report ${OTHER_REPORT_ID.slice(0, 4)}` }).first().waitFor();
  await assertClean();
  await choose(page);
  await record(page, api);
  await assertMessage(page, UNCONFIRMED);

  // Another tab signs in as someone else, the way the session library announces it.
  const reads = api.reads;
  await context.clearCookies();
  await context.addCookies([cookieFor(sessionFor(OTHER_READER))]);
  const other = await context.newPage();
  await other.goto(ORIGIN);
  await other.evaluate((session) => {
    new BroadcastChannel('sb-workspace-auth-token').postMessage({ event: 'SIGNED_IN', session });
  }, sessionFor(OTHER_READER));
  await until(() => api.reads > reads);
  await page.getByRole('radio', { name: /Needs revision/ }).waitFor();
  await assertClean();
  await choose(page);
  await record(page, api);
  assert.equal(new Set(api.keys).size, 3);
  await context.close();
});
