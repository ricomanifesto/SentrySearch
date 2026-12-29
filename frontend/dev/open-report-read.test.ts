import assert from 'node:assert/strict';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import { chromium, type Browser, type BrowserContext, type Page, type Route } from 'playwright-core';
import { briefingFixture } from './briefing-fixture';

const ORIGIN = 'http://workspace.test';
const REPORT = { ...briefingFixture(), id: 'archive-audit', tool_name: 'Archive audit' };
const REPORT_PATH = `/reports/${REPORT.id}`;
const LIST_TITLE = { from: '/reports', link: REPORT.tool_name };
const LINKS = [LIST_TITLE, { from: '/reports', link: 'Open record' }, { from: '/dashboard', link: REPORT.tool_name }];

let browser: Browser;
let script: string;

before(async () => {
  // Real pages, link, session and query code. Only the router and the network are replaced.
  const bundle = await build({
    stdin: {
      resolveDir: process.cwd(),
      loader: 'tsx',
      contents: `
        import { useEffect, useState } from 'react';
        import { createRoot } from 'react-dom/client';
        import { useQueryClient } from '@tanstack/react-query';
        import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
        import { PathParamsContext, PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
        import { Providers } from './src/lib/providers';
        import { Navigation } from './src/components/layout/navigation';
        import ReportsPage from './src/app/reports/page';
        import Dashboard from './src/app/dashboard/page';
        import ReportDetailPage from './src/app/reports/[id]/page';

        const router = { back() {}, forward() {}, refresh() {}, push() {}, prefetch() {},
          replace(url) { window.replacedWith = url; } };
        const search = new URLSearchParams();
        function Workspace() {
          const [path, setPath] = useState(location.pathname);
          const queryClient = useQueryClient();
          useEffect(() => {
            window.savedReports = () => queryClient.getQueryCache().findAll({ queryKey: ['report'] }).length;
            // The page shell arrives only when a test says so.
            window.deliverShell = () => { history.pushState(null, '', window.navigatedTo); setPath(window.navigatedTo); };
          }, [queryClient]);
          return (
            <PathnameContext.Provider value={path}>
              <Navigation />
              {path === '/reports' && <ReportsPage />}
              {path === '/dashboard' && <Dashboard />}
              {path.startsWith('/reports/') && (
                <PathParamsContext.Provider value={{ id: path.split('/')[2] }}><ReportDetailPage /></PathParamsContext.Provider>
              )}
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
    // Next's build makes the same swap for app routes.
    alias: { 'next/link': 'next/dist/client/app-dir/link' },
    plugins: [{
      name: 'held-navigation',
      setup({ onResolve, onLoad }) {
        onResolve({ filter: /\/components\/(?:navigator|links)$/ }, ({ path }) => ({ path, namespace: 'held-navigation' }));
        onLoad({ filter: /.*/, namespace: 'held-navigation' }, () => ({
          contents: `
            exports.IDLE_LINK_STATUS = { pending: false };
            exports.mountLinkInstance = () => null;
            exports.unmountLinkForCurrentNavigation = exports.unmountPrefetchableInstance = exports.onNavigationIntent = () => {};
            exports.navigate = (href) => { window.navigatedTo = href; };
          `,
        }));
      },
    }],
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
    // A tab opened from a link can start loading before its requests are intercepted.
    args: ['--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND'],
  });
});

after(async () => browser?.close());

declare global {
  interface Window {
    navigatedTo?: string;
    replacedWith?: string;
    savedReports: () => number;
    deliverShell: () => void;
  }
}

const base64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function sessionFor(id: string) {
  const expires_at = Math.floor(Date.now() / 1000) + 36000;
  const access_token = `${base64url({ alg: 'HS256', typ: 'JWT' })}.${base64url({ sub: id, exp: expires_at })}.test`;
  return { access_token, token_type: 'bearer', expires_in: 36000, expires_at, refresh_token: 'test', user: { id, email: `${id}@example.test` } };
}

const cookieFor = (session: unknown) => (
  { name: 'sb-session-auth-token', value: `base64-${base64url(session)}`, url: ORIGIN }
);

function backendReply(path: string) {
  if (path === '/backend/api/search/filters') return { threat_types: [], categories: [], tags: [] };
  if (path === '/backend/api/analytics/dashboard') {
    return { summary: { total_reports: 1 }, threat_distribution: {}, quality_distribution: [], recent_activity: [] };
  }
  return { reports: [REPORT], pagination: { page: 1, limit: 20, total: 1, pages: 1 } };
}

/** Opens a workspace page. Report reads and sign-outs wait in `reads` and `signOuts` until a test answers them. */
async function open(from: string) {
  const context = await browser.newContext();
  const session = sessionFor('first-reader');
  await context.addCookies([cookieFor(session)]);
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  const reads: Route[] = [];
  const signOuts: Route[] = [];
  const errors: Error[] = [];
  page.on('pageerror', (error) => errors.push(error));
  await context.route('**/*', async (route) => {
    const { pathname, origin } = new URL(route.request().url());
    if (route.request().isNavigationRequest()) {
      await route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' });
    } else if (pathname === '/auth/v1/logout') {
      signOuts.push(route);
    } else if (origin !== ORIGIN) {
      await route.abort();
    } else if (pathname.startsWith('/backend/api/reports/')) {
      reads.push(route);
    } else {
      await route.fulfill({ json: backendReply(pathname) });
    }
  });
  await page.goto(ORIGIN + from);
  await page.addScriptTag({ content: script });
  return { context, page, reads, signOuts, errors };
}

/** Another tab announces an account change the way the session library does. */
async function announce(context: BrowserContext, event: string, session: ReturnType<typeof sessionFor> | null) {
  await context.clearCookies();
  if (session) await context.addCookies([cookieFor(session)]);
  const other = await context.newPage();
  await other.goto(ORIGIN + '/other');
  await other.evaluate((message) => {
    new BroadcastChannel('sb-session-auth-token').postMessage(message);
  }, { event, session });
}

const reportLink = (page: Page, name: string) => page.locator(`a[href="${REPORT_PATH}"]`, { hasText: name }).first();
const shownReport = (page: Page) => page.getByRole('heading', { level: 1, name: REPORT.tool_name });
const navigated = (page: Page) => page.waitForFunction((path) => window.navigatedTo === path, REPORT_PATH);
const deliverShell = (page: Page) => page.evaluate(() => window.deliverShell());
const savedReports = (page: Page) => page.evaluate(() => window.savedReports());
/** Lets requests that the page has already queued reach the route handler. */
const settle = (page: Page) => page.waitForTimeout(150);

for (const { from, link } of LINKS) {
  for (const key of ['click', 'Enter'] as const) {
    test(`${key} on "${link}" in ${from} starts the one read that the page then joins`, async () => {
      const { context, page, reads, errors } = await open(from);
      if (key === 'click') await reportLink(page, link).click();
      else await reportLink(page, link).press(key);
      await navigated(page);
      await settle(page);
      assert.equal(reads.length, 1, 'the read starts before the page shell arrives');
      assert.equal(new URL(reads[0].request().url()).search, '?include_content=true');

      await deliverShell(page);
      // The placeholder has no height without the site's styles.
      await page.getByRole('status', { name: 'Loading report record' }).waitFor({ state: 'attached' });
      await settle(page);
      assert.equal(reads.length, 1, 'the page joins the running read');

      await reads[0].fulfill({ json: REPORT });
      await shownReport(page).waitFor();
      await settle(page);
      assert.equal(reads.length, 1);
      assert.deepEqual(errors, []);
      await context.close();
    });
  }
}

test('hover, an abandoned press, right click and opening another tab start no read in the list tab', async () => {
  const { context, page, reads } = await open('/reports');
  const link = reportLink(page, LIST_TITLE.link);
  await link.hover();
  await page.mouse.down();
  await page.mouse.move(0, 0);
  await page.mouse.up();
  await link.click({ button: 'right' });
  await page.keyboard.press('Escape');
  await Promise.all([context.waitForEvent('page'), link.click({ button: 'middle' })]);
  await Promise.all([context.waitForEvent('page'), link.click({ modifiers: ['ControlOrMeta'] })]);
  await settle(page);
  assert.equal(reads.length, 0);
  assert.equal(await page.evaluate(() => window.navigatedTo), undefined);

  await page.bringToFront();
  await link.click();
  await navigated(page);
  await settle(page);
  assert.equal(reads.length, 1, 'an ordinary click on the same link still reads');
  await context.close();
});

test('a refused early read shows the usual error screen without an unhandled error', async () => {
  const { context, page, reads, errors } = await open('/reports');
  await reportLink(page, LIST_TITLE.link).click();
  await navigated(page);
  await settle(page);
  assert.equal(reads.length, 1);
  await reads[0].fulfill({ status: 404, json: { detail: 'Not found' } });
  await settle(page);
  assert.deepEqual(errors, []);

  // The page asks again, because a refusal is not a saved report.
  await deliverShell(page);
  while (reads.length < 2) await settle(page);
  await reads[1].fulfill({ status: 404, json: { detail: 'Not found' } });
  await page.getByRole('alert').filter({ hasText: 'could not be opened' }).waitFor();
  assert.equal(reads.length, 2);
  assert.deepEqual(errors, []);
  await context.close();
});

for (const next of ['signed out', 'another account'] as const) {
  test(`${next} during the read leaves no report in memory`, async () => {
    const { context, page, reads, errors } = await open('/reports');
    await reportLink(page, LIST_TITLE.link).click();
    await navigated(page);
    await settle(page);
    assert.equal(reads.length, 1);
    assert.equal(await savedReports(page), 1);

    const session = next === 'signed out' ? null : sessionFor('second-reader');
    await announce(context, session ? 'SIGNED_IN' : 'SIGNED_OUT', session);
    await page.waitForFunction(() => window.savedReports() === 0);

    // The first account's answer arrives late. The browser may already have dropped the request.
    await reads[0].fulfill({ json: REPORT }).catch(() => undefined);
    await settle(page);
    assert.equal(await savedReports(page), 0);

    await deliverShell(page);
    if (session) {
      while (reads.length < 2) await settle(page);
      assert.equal(await reads[1].request().headerValue('authorization'), `Bearer ${session.access_token}`);
    } else {
      await page.waitForFunction(() => window.replacedWith?.startsWith('/auth/signin'));
      assert.equal(reads.length, 1);
    }
    assert.equal(await shownReport(page).count(), 0);
    assert.deepEqual(errors, []);
    await context.close();
  });
}

/** Uses the page's own sign-out button, with the report link followed in the same tick if asked. */
async function signOut(page: Page, signOuts: Route[], followLink = false) {
  const link = await reportLink(page, LIST_TITLE.link).elementHandle();
  await page.getByRole('button', { name: 'Sign out' }).evaluate((button, other) => {
    (button as HTMLElement).click();
    (other as HTMLElement | null)?.click();
  }, followLink ? link : null);
  while (signOuts.length === 0) await settle(page);
}

const answerSignOut = (route: Route, status: number) => (
  route.fulfill({ status, headers: { 'access-control-allow-origin': '*' }, ...(status === 204 ? {} : { json: {} }) })
);
const atSignIn = (page: Page) => page.waitForFunction(() => window.replacedWith?.startsWith('/auth/signin'));

for (const answered of ['before', 'after'] as const) {
  test(`a report opened as sign-out starts and answered ${answered} it completes is gone for the next account`, async () => {
    const { context, page, reads, signOuts, errors } = await open('/reports');
    await signOut(page, signOuts, true);
    await navigated(page);
    while (reads.length === 0) await settle(page);
    if (answered === 'before') {
      await reads[0].fulfill({ json: REPORT });
      await settle(page);
    }
    await answerSignOut(signOuts[0], 204);
    await atSignIn(page);
    if (answered === 'after') await reads[0].fulfill({ json: REPORT }).catch(() => undefined);
    await settle(page);
    const kept = await savedReports(page);

    const session = sessionFor('second-reader');
    await announce(context, 'SIGNED_IN', session);
    await reportLink(page, LIST_TITLE.link).waitFor();
    await deliverShell(page);
    await settle(page);
    assert.equal(await shownReport(page).count(), 0, "the first account's report is not shown");
    assert.equal(kept, 0, 'nothing stays in memory once sign-out completes');
    while (reads.length < 2) await settle(page);
    assert.equal(await reads[1].request().headerValue('authorization'), `Bearer ${session.access_token}`);
    await reads[1].fulfill({ json: { ...REPORT, tool_name: 'Second audit' } });
    await page.getByRole('heading', { level: 1, name: 'Second audit' }).waitFor();
    assert.equal(reads.length, 2);
    assert.deepEqual(errors, []);
    await context.close();
  });
}

test('an ordinary sign-out empties memory and goes to sign-in without another read', async () => {
  const { context, page, reads, signOuts, errors } = await open('/reports');
  await reportLink(page, LIST_TITLE.link).click();
  await navigated(page);
  while (reads.length === 0) await settle(page);
  await reads[0].fulfill({ json: REPORT });
  await settle(page);
  assert.equal(await savedReports(page), 1);

  await signOut(page, signOuts);
  assert.equal(await savedReports(page), 0, 'memory is emptied before the session ends');
  await answerSignOut(signOuts[0], 204);
  await atSignIn(page);
  await settle(page);
  assert.equal(await savedReports(page), 0);
  assert.equal(reads.length, 1);
  assert.equal(signOuts.length, 1);
  assert.deepEqual(errors, []);
  await context.close();
});

for (const refreshed of [false, true]) {
  test(`after a failed sign-out${refreshed ? ' and a token refresh' : ''}, memory lasts until another account takes over`, async () => {
    const { context, page, reads, signOuts, errors } = await open('/reports');
    await signOut(page, signOuts);
    await answerSignOut(signOuts[0], 500);
    await settle(page);
    assert.equal(await page.evaluate(() => window.replacedWith), undefined, 'the account stays signed in');

    await reportLink(page, LIST_TITLE.link).click();
    await navigated(page);
    while (reads.length === 0) await settle(page);
    await reads[0].fulfill({ json: REPORT });
    await settle(page);
    if (refreshed) {
      await announce(context, 'TOKEN_REFRESHED', sessionFor('first-reader'));
      await settle(page);
    }
    assert.equal(await savedReports(page), 1);

    await announce(context, 'SIGNED_IN', sessionFor('second-reader'));
    await settle(page);
    assert.equal(await savedReports(page), 0, 'another account starts with empty memory');
    assert.equal(reads.length, 1);
    assert.deepEqual(errors, []);
    await context.close();
  });
}
