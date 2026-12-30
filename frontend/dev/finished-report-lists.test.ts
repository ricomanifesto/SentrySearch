import assert from 'node:assert/strict';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import { chromium, type Browser } from 'playwright-core';
import { briefingFixture } from './briefing-fixture';

// A report request needs an address that the browser treats as secure.
const ORIGIN = 'http://localhost';
const NAME = 'Archive audit';
const ID = 'archive-audit';

let browser: Browser;
let script: string;

declare global {
  interface Window {
    visit: (url: string) => void;
    setHidden: (hidden: boolean) => void;
  }
}

before(async () => {
  // Real pages, session and query code. Only the router and the network are replaced.
  const bundle = await build({
    stdin: {
      resolveDir: process.cwd(),
      loader: 'tsx',
      contents: `
        import { useState } from 'react';
        import { createRoot } from 'react-dom/client';
        import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
        import { PathParamsContext, PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
        import { Providers } from './src/lib/providers';
        import GeneratePage from './src/app/generate/page';
        import ReportsPage from './src/app/reports/page';
        import Dashboard from './src/app/dashboard/page';
        import ExportPage from './src/app/export/page';
        import ReportDetailPage from './src/app/reports/[id]/page';

        let hidden = false;
        Object.defineProperty(document, 'visibilityState', { get: () => (hidden ? 'hidden' : 'visible') });
        window.setHidden = (value) => { hidden = value; document.dispatchEvent(new Event('visibilitychange', { bubbles: true })); };

        function App() {
          const [url, setUrl] = useState(new URL(location.href));
          const [router] = useState(() => {
            const visit = (next) => setUrl(new URL(next, location.origin));
            window.visit = visit;
            return { back() {}, forward() {}, refresh() {}, prefetch() {}, push: visit, replace: visit };
          });
          const path = url.pathname;
          return (
            <AppRouterContext.Provider value={router}>
              <PathnameContext.Provider value={path}>
                <SearchParamsContext.Provider value={url.searchParams}>
                  <Providers>
                    {path === '/generate' && <GeneratePage />}
                    {path === '/reports' && <ReportsPage />}
                    {path === '/dashboard' && <Dashboard />}
                    {path === '/export' && <ExportPage />}
                    {path.startsWith('/reports/') && (
                      <PathParamsContext.Provider value={{ id: path.split('/')[2] }}><ReportDetailPage /></PathParamsContext.Provider>
                    )}
                  </Providers>
                </SearchParamsContext.Provider>
              </PathnameContext.Provider>
            </AppRouterContext.Provider>
          );
        }
        createRoot(document.getElementById('root')).render(<App />);
      `,
    },
    bundle: true,
    jsx: 'automatic',
    write: false,
    define: {
      'process.env': '{}',
      'process.env.NODE_ENV': '"production"',
      'process.env.NEXT_PUBLIC_API_URL': '"/backend"',
      'process.env.NEXT_PUBLIC_SUPABASE_URL': '"http://session.test"',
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

type Stage = 'generating' | 'evaluating' | 'stalled' | 'finished' | 'deleted';
const FIELDS = {
  generating: { status: 'generating', generation_stage: 'researching', evaluation_status: 'unrecorded', review_status: 'generating' },
  evaluating: { status: 'completed', generation_stage: 'completed', evaluation_status: 'pending', review_status: 'evaluation_pending' },
  // Nobody works on this evaluation any more. Only the report page is told so; a list row stays as it was.
  stalled: { status: 'completed', generation_stage: 'completed', evaluation_status: 'pending', review_status: 'needs_evaluation' },
  finished: { status: 'completed', generation_stage: 'completed', evaluation_status: 'completed', review_status: 'needs_attention' },
};

const finished = (id: string) => ({
  ...briefingFixture(), id, tool_name: id, review_status: 'reviewable', eligible_for_acceptance: true, eligible_for_handoff: true,
});

const cookieName = 'sb-session-auth-token';
function sessionFor(id: string) {
  const expires_at = Math.floor(Date.now() / 1000) + 36000;
  const access_token = `${base64url({ alg: 'HS256', typ: 'JWT' })}.${base64url({ sub: id, exp: expires_at })}.test`;
  return { access_token, token_type: 'bearer', expires_in: 36000, expires_at, refresh_token: 'test', user: { id, email: `${id}@example.test` } };
}
const cookieFor = (id: string) => ({ name: cookieName, value: `base64-${base64url(sessionFor(id))}`, url: ORIGIN });

/** Opens the app on a controlled clock with a server that holds the new report and any older, finished ones. */
async function open(from: string, saved: string[] = []) {
  const context = await browser.newContext();
  await context.addCookies([cookieFor('reader')]);
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  const server = { stage: 'generating' as Stage, online: true, listStatus: 200, saved, reportReads: 0, listReads: 0, open: 0, createdAt: new Date().toISOString() };
  page.on('request', () => { server.open++; });
  page.on('requestfinished', () => { server.open--; });
  page.on('requestfailed', () => { server.open--; });
  await context.route('**/*', async (route) => {
    const request = route.request();
    const { pathname, origin, searchParams } = new URL(request.url());
    if (request.isNavigationRequest()) {
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' });
    }
    if (origin !== ORIGIN) return route.abort();
    const report = { ...briefingFixture(), id: ID, tool_name: NAME, created_at: server.createdAt, ...(server.stage === 'deleted' ? {} : FIELDS[server.stage]) };
    if (pathname.startsWith('/backend/api/reports/idempotency/')) {
      return route.fulfill({ status: 202, json: { report_id: ID, status: 'generating', message: 'Started' } });
    }
    if (pathname === `/backend/api/reports/${ID}`) server.reportReads++;
    const list = pathname === '/backend/api/search' || pathname === '/backend/api/reports';
    if (list) server.listReads++;
    if (!server.online) return route.abort('internetdisconnected');
    if (pathname === `/backend/api/reports/${ID}`) {
      return server.stage === 'deleted'
        ? route.fulfill({ status: 404, json: { detail: 'Report not found' } })
        : route.fulfill({ json: report });
    }
    if (list) {
      // The default queue holds only reports that need a decision.
      if (server.stage === 'stalled') Object.assign(report, FIELDS.evaluating);
      if (server.listStatus !== 200) return route.fulfill({ status: server.listStatus, json: { detail: 'Unavailable' } });
      const { requires_action, review_statuses: states } = request.postDataJSON() ?? {};
      const listed = requires_action || searchParams.has('requires_action') ? server.stage === 'finished' : (states?.includes(report.review_status) ?? true);
      const reports = [
        ...(listed ? [report] : []),
        ...server.saved.map(finished),
      ];
      return route.fulfill({ json: {
        reports,
        pagination: { page: 1, limit: 20, total: reports.length, pages: Math.min(1, reports.length) },
      } });
    }
    if (pathname === '/backend/api/reports/batch') return route.fulfill({ json: { reports: request.postDataJSON().report_ids.map(finished) } });
    if (pathname === '/backend/api/search/filters') return route.fulfill({ json: { threat_types: [], categories: [], tags: [] } });
    return route.fulfill({ json: {
      summary: { total_reports: 1 }, threat_distribution: {}, quality_distribution: [], recent_activity: [],
    } });
  });
  await page.clock.install();
  await page.goto(ORIGIN + from);
  await page.addScriptTag({ content: script });

  /** Moves the clock and lets the requests of each step answer. */
  const pass = async (seconds: number, until?: () => Promise<boolean>, step = 1) => {
    for (let passed = 0; passed < seconds; passed += step) {
      if (await until?.()) return passed;
      await page.clock.runFor(step * 1000);
      // The clock is controlled, but requests and their handlers still take real time.
      do {
        // A round trip to the page delivers the requests that this step has just started.
        await page.evaluate(() => 0);
        await page.waitForTimeout(8);
      } while (server.open > 0);
    }
    return seconds;
  };
  const listed = () => page.locator(`a[href="/reports/${ID}"]`).first().isVisible();
  const visit = async (url: string) => { await page.evaluate((next) => window.visit(next), url); await pass(1); };
  const generate = async () => {
    await page.locator('#tool_name').fill(NAME);
    await page.locator('button[type=submit]').click();
    const { reportReads } = server;
    const opened = await pass(30, async () => server.reportReads > reportReads);
    assert.ok(opened < 30, 'the page of the new report reads it');
  };
  return { context, page, server, pass, listed, visit, generate };
}

test('a library left open shows a new report soon after it finishes', async () => {
  const { context, server, pass, listed, visit, generate } = await open('/generate');
  await generate();
  await visit('/reports');
  await pass(120);
  assert.equal(await listed(), false);
  server.stage = 'evaluating';
  await pass(30);
  server.stage = 'finished';
  const late = await pass(400, listed);
  assert.ok(late <= 12, `the report appeared ${late} s after it finished`);

  const { reportReads, listReads } = server;
  await pass(120);
  assert.deepEqual([server.reportReads, server.listReads], [reportReads, listReads], 'a finished report needs no more reads');
  await context.close();
});

for (const elsewhere of ['/dashboard', `/reports/${ID}`]) {
  test(`a library opened during the run is current again after a stay on ${elsewhere}`, async () => {
    const { context, page, server, pass, listed, visit, generate } = await open('/generate');
    await generate();
    await visit('/reports');
    assert.ok(await pass(10, () => page.getByText('No reports currently need action').isVisible()) < 10, 'the library has an answer to keep');
    await visit(elsewhere);
    server.stage = 'evaluating';
    await pass(30);
    server.stage = 'finished';
    await pass(12);
    await visit('/reports');
    const late = await pass(400, listed);
    assert.ok(late <= 2, `the report appeared ${late} s after the return`);
    await context.close();
  });
}

test('the open report page stays the only reader of its report', async () => {
  const { context, server, pass, generate } = await open('/generate');
  await generate();
  const before = server.reportReads;
  await pass(60);
  const reads = server.reportReads - before;
  assert.ok(reads >= 14 && reads <= 16, `one read every 4 s, not ${reads} in a minute`);
  await context.close();
});

test('a listed run that this tab did not start updates its own row', async () => {
  const { context, page, server, pass, listed } = await open('/reports?review_state=generating');
  assert.ok(await pass(10, listed) < 10, 'the run is listed');
  const before = server.listReads;
  server.stage = 'finished';
  const late = await pass(400, async () => !(await listed()));
  assert.ok(late <= 12, `the row changed ${late} s after the run finished`);
  const { listReads } = server;
  assert.ok(listReads - before <= 2);
  await pass(120);
  assert.equal(server.listReads, listReads, 'a list without a run needs no more reads');
  assert.equal(await page.getByRole('alert').count(), 0);
  await context.close();
});

test('a dropped connection and a hidden tab only delay the update', async () => {
  const { context, page, server, pass, listed, visit, generate } = await open('/generate');
  await generate();
  await visit('/reports');
  server.online = false;
  await pass(60);
  server.stage = 'finished';
  server.online = true;
  const late = await pass(400, listed);
  assert.ok(late <= 20, `the report appeared ${late} s after the connection came back`);

  server.stage = 'generating';
  await visit('/generate');
  await generate();
  await visit('/reports');
  await page.evaluate(() => window.setHidden(true));
  await pass(12);
  const { reportReads, listReads } = server;
  await pass(120);
  assert.deepEqual([server.reportReads, server.listReads], [reportReads, listReads], 'a hidden tab reads nothing');
  server.stage = 'finished';
  await page.evaluate(() => window.setHidden(false));
  const back = await pass(400, listed);
  assert.ok(back <= 12, `the report appeared ${back} s after the tab was shown`);
  await context.close();
});

test('a stalled evaluation is not read again once its report says so', async () => {
  const { context, server, pass, visit, generate } = await open('/generate');
  await generate();
  await visit('/reports');
  server.stage = 'stalled';
  await pass(12);
  const { reportReads, listReads } = server;
  await pass(120);
  assert.deepEqual([server.reportReads, server.listReads], [reportReads, listReads]);
  await context.close();
});

for (const stage of ['generating', 'evaluating'] as const) {
  for (const place of ['a watched report', 'a listed row']) {
    test(`${place} that stays ${stage} is checked for an hour at most`, async () => {
      // The server may not close a crashed run until its owner starts another report.
      const watched = place === 'a watched report';
      const { context, server, pass, listed, visit, generate } = await open(watched ? '/generate' : '/reports?review_state=all');
      if (watched) await generate();
      server.stage = stage;
      if (watched) {
        await pass(12);
        await visit('/reports');
      } else {
        assert.ok(await pass(20, listed) < 20);
      }
      const reads = () => server.reportReads + server.listReads;
      const early = reads();
      await pass(3000, undefined, 10);
      assert.ok(reads() - early > 200, 'a slow run is still checked after 50 minutes');
      await pass(700, undefined, 10);
      const late = reads();
      await pass(1200, undefined, 10);
      assert.equal(reads(), late);
      await context.close();
    });
  }
}

test('a new evaluation of an old report is followed', async () => {
  const { context, server, pass, visit } = await open(`/reports/${ID}`);
  server.createdAt = '2026-01-01T00:00:00Z';
  server.stage = 'evaluating';
  await pass(6);
  await visit('/reports');
  const { reportReads } = server;
  await pass(60);
  assert.ok(server.reportReads - reportReads >= 5);
  await context.close();
});

test('a deleted report is not asked for again', async () => {
  const { context, server, pass, visit, generate } = await open('/generate');
  await generate();
  await visit('/reports');
  server.stage = 'deleted';
  await pass(30);
  const { reportReads } = server;
  await pass(120);
  assert.equal(server.reportReads, reportReads);
  await context.close();
});

for (const next of [null, 'second-reader']) {
  test(`${next ? 'another account' : 'sign-out'} ends the watch on the first account's report`, async () => {
    const { context, server, pass, visit, generate } = await open('/generate');
    await generate();
    await visit('/reports');
    // Another tab announces the change the way the session library does.
    await context.clearCookies();
    if (next) await context.addCookies([cookieFor(next)]);
    const other = await context.newPage();
    await other.goto(`${ORIGIN}/other`);
    await other.evaluate(
      ([name, session]) => new BroadcastChannel(name as string).postMessage({ event: session ? 'SIGNED_IN' : 'SIGNED_OUT', session }),
      [cookieName, next && sessionFor(next)],
    );
    await pass(2);
    const { reportReads } = server;
    await pass(120);
    assert.equal(server.reportReads, reportReads);
    await context.close();
  });
}

for (const place of ['/reports', '/dashboard']) {
  test(`a failed refresh keeps the reports on ${place} and is tried again`, async () => {
    const { context, page, server, pass, listed, visit, generate } = await open('/generate', ['Earlier report']);
    await generate();
    await visit(place);
    const earlier = page.getByRole('link', { name: 'Earlier report' }).first();
    assert.ok(await pass(10, () => earlier.isVisible()) < 10);
    server.listStatus = 500;
    server.stage = 'finished';
    await pass(40);
    assert.ok(await earlier.isVisible(), 'the reports stay on the page');
    assert.ok(await page.getByText('may be out of date').isVisible());
    server.listStatus = 200;
    const late = await pass(400, listed);
    assert.ok(late <= 35, `the report appeared ${late} s after the server recovered`);
    assert.equal(await page.getByText('may be out of date').count(), 0);
    await context.close();
  });
}

test('a list that keeps failing is tried for an hour at most', async () => {
  const { context, server, pass, visit, generate } = await open('/generate', ['Earlier report']);
  await generate();
  await visit('/reports');
  server.listStatus = 500;
  server.stage = 'finished';
  await pass(3700, undefined, 10);
  const { listReads } = server;
  await pass(600, undefined, 10);
  assert.equal(server.listReads, listReads);
  await context.close();
});

for (const status of [401, 403]) {
  test(`a list refused with ${status} is withdrawn and not asked for again`, async () => {
    const { context, page, server, pass, listed, visit } = await open('/reports?review_state=all');
    assert.ok(await pass(20, listed) < 20);
    server.listStatus = status;
    await pass(15);
    const { listReads } = server;
    await pass(120);
    assert.equal(server.listReads, listReads);
    assert.equal(await listed(), false, 'refused reports are not kept on the page');
    assert.ok(await page.getByRole('heading', { name: 'Reports could not be loaded' }).isVisible());

    server.listStatus = 500;
    await page.getByRole('button', { name: 'Try again' }).click();
    await pass(10);
    assert.equal(await listed(), false, 'a later failure does not bring them back');
    await visit('/reports?review_state=all&sort_order=asc');
    assert.equal(await listed(), false, 'nor does another view while it loads');
    await context.close();
  });
}

test('a comparison in progress survives a finished run', async () => {
  const { context, page, server, pass, listed, visit, generate } = await open('/generate', ['First', 'Second']);
  await generate();
  await visit('/reports');
  await page.getByText('Compare reports').click();
  const slots = [page.locator('#compare-slot-0'), page.locator('#compare-slot-1')];
  await slots[0].selectOption('First');
  await slots[1].selectOption('Second');
  server.stage = 'evaluating';
  await pass(12);
  server.stage = 'finished';
  assert.ok(await pass(30, listed) < 30);
  assert.ok(await slots[0].isVisible(), 'the panel stays open');
  assert.deepEqual(await Promise.all(slots.map((slot) => slot.inputValue())), ['First', 'Second']);
  const compare = page.getByRole('button', { name: 'Compare selection' });
  assert.ok(await compare.isEnabled());

  await context.close();
});

test('a comparison drops a report that left the list', async () => {
  const { context, page, server, pass, listed } = await open('/reports?review_state=all', ['First', 'Second', 'Third']);
  assert.ok(await pass(20, listed) < 20);
  await page.getByText('Compare reports').click();
  const slots = [page.locator('#compare-slot-0'), page.locator('#compare-slot-1')];
  await slots[0].selectOption('First');
  await slots[1].selectOption('Second');
  await page.getByRole('button', { name: 'Compare selection' }).click();
  const result = page.getByRole('heading', { name: /Side by side|What changed/ });
  assert.ok(await pass(9, () => result.isVisible()) < 9);
  server.saved = ['First', 'Third'];
  await pass(12);
  assert.equal(await result.count(), 0, 'its result goes with it');
  assert.deepEqual(await Promise.all(slots.map((slot) => slot.inputValue())), ['First', '']);
  assert.ok(await page.getByRole('button', { name: 'Compare selection' }).isDisabled());
  await context.close();
});

test('a finished run does not disturb a package that is being prepared', async () => {
  const { context, page, server, pass, visit, generate } = await open('/generate', ['Earlier report']);
  await generate();
  await visit('/export');
  assert.ok(await pass(10, () => page.getByText('Earlier report').first().isVisible()) < 10);
  const { listReads } = server;
  server.listStatus = 500;
  server.stage = 'finished';
  await pass(40);
  assert.equal(server.listReads, listReads);
  assert.ok(await page.getByText('Earlier report').first().isVisible());
  assert.equal(await page.getByRole('alert').count(), 0);
  await context.close();
});
