import assert from 'node:assert/strict';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import { chromium, type Browser, type Page, type Route } from 'playwright-core';
import { briefingFixture } from './briefing-fixture';

const ORIGIN = 'https://workspace.test';
const LOADING = '[role="status"][aria-label="Loading report record"]';
const UNAVAILABLE = 'Report record unavailable';

let browser: Browser;
let script: string;

declare global {
  interface Window {
    workspace: {
      signIn: (user: string) => Promise<void>;
      signOut: () => Promise<void>;
      refresh: () => Promise<void>;
      requestReset: () => Promise<void>;
      open: () => void;
      memory: () => string;
      offlineCopy: () => Promise<string>;
      redirects: string[];
      accounts: string[];
      shown: string[];
    };
  }
}

// The real providers, auth client, API client and pages. Only the router and the network are replaced.
const harness = `
  import { createRoot } from 'react-dom/client';
  import { useQueryClient } from '@tanstack/react-query';
  import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
  import { PathParamsContext, PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
  import { Providers } from './src/lib/providers';
  import { createClient } from './src/lib/supabase';
  import { REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME } from './src/lib/local-report-cache';
  import AnalyticsPage from './src/app/analytics/page';
  import GeneratePage from './src/app/generate/page';
  import ReportDetailPage from './src/app/reports/[id]/page';
  import ResetPasswordPage from './src/app/auth/reset-password/page';

  const { auth } = createClient();
  const settled = ({ error }) => { if (error) throw error; };
  const redirects = [];
  const accounts = [];
  const shown = [];
  let memory = () => '';
  auth.onAuthStateChange((event, session) => { accounts.push(event + ':' + (session?.user.id ?? '')); });
  new MutationObserver(() => shown.push(document.body.innerText)).observe(document.body, {
    childList: true, subtree: true, characterData: true,
  });

  const pages = {
    '/analytics': AnalyticsPage, '/generate': GeneratePage, '/reports/shared': ReportDetailPage,
    '/auth/reset-password': ResetPasswordPage,
  };
  const CurrentPage = pages[location.pathname];
  const router = {
    back() {}, forward() {}, refresh() {}, push() {}, prefetch() {},
    replace: (url) => redirects.push(url), bfcacheId: 'test',
  };
  function Memory() {
    const client = useQueryClient();
    memory = () => JSON.stringify(client.getQueryCache().getAll().map(({ queryKey, state }) => [queryKey, state.data]));
    return null;
  }
  window.workspace = {
    signIn: async (user) => settled(await auth.signInWithPassword({ email: user + '@example.test', password: 'x' })),
    signOut: async () => settled(await auth.signOut({ scope: 'local' })),
    refresh: async () => settled(await auth.refreshSession()),
    requestReset: async () => settled(await auth.resetPasswordForEmail('reader-b@example.test')),
    memory: () => memory(),
    offlineCopy: () => new Promise((resolve, reject) => {
      const opening = indexedDB.open(REPORT_REPLICA_DB_NAME);
      opening.onerror = () => reject(opening.error);
      opening.onsuccess = () => {
        const stored = opening.result.transaction(REPORT_REPLICA_STORE_NAME).objectStore(REPORT_REPLICA_STORE_NAME).getAll();
        stored.onsuccess = () => { opening.result.close(); resolve(JSON.stringify(stored.result)); };
        stored.onerror = () => reject(stored.error);
      };
    }),
    redirects, accounts, shown,
    open: () => createRoot(document.getElementById('root')).render(
      <AppRouterContext.Provider value={router}>
        <PathnameContext.Provider value={location.pathname}>
          <SearchParamsContext.Provider value={new URLSearchParams()}>
            <PathParamsContext.Provider value={{ id: 'shared' }}>
              <Providers>
                <Memory />
                <CurrentPage />
              </Providers>
            </PathParamsContext.Provider>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    ),
  };
`;

before(async () => {
  const bundle = await build({
    stdin: { contents: harness, resolveDir: '.', loader: 'tsx' },
    bundle: true,
    write: false,
    jsx: 'automatic',
    define: {
      'process.env': '{}',
      'process.env.NODE_ENV': '"production"',
      'process.env.NEXT_PUBLIC_API_URL': JSON.stringify(ORIGIN),
      'process.env.NEXT_PUBLIC_SUPABASE_URL': JSON.stringify(ORIGIN),
      'process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY': '"offline"',
    },
  });
  script = bundle.outputFiles[0].text;
  browser = await chromium.launch(process.env.CHROME_PATH
    ? { executablePath: process.env.CHROME_PATH }
    : { channel: 'chrome' });
});

after(async () => browser?.close());

function session(user: string) {
  return {
    access_token: `token-${user}`,
    refresh_token: `refresh-${user}`,
    token_type: 'bearer',
    expires_in: 3600,
    user: { id: user, aud: 'authenticated', email: `${user}@example.test`, app_metadata: {}, user_metadata: {} },
  };
}

function reportFor(user: string) {
  return { ...briefingFixture(), id: 'shared', tool_name: `Report for ${user}`, content_preview: `Judged by ${user}` };
}

type Reply = (route: Route, user: string) => Promise<void> | void;

async function openAs(
  path: string,
  reply: Reply,
  link?: { address: string; requestedHere: boolean },
  beforeOpen?: (page: Page) => Promise<void>,
) {
  const context = await browser.newContext();
  const reads: string[] = [];
  await context.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (request.isNavigationRequest()) {
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' });
    }
    if (url.pathname.startsWith('/auth/v1/token')) {
      const { email, refresh_token: token, auth_code: code } = request.postDataJSON();
      if (code) {
        return code === 'unused'
          ? route.fulfill({ json: session('reader-b') })
          : route.fulfill({ status: 404, json: { code: 'flow_state_not_found', message: 'Invalid flow state' } });
      }
      return route.fulfill({ json: session(email ? email.split('@')[0] : token.replace('refresh-', '')) });
    }
    if (url.pathname === '/auth/v1/recover') return route.fulfill({ json: {} });
    const user = (request.headers().authorization ?? '').replace('Bearer token-', '');
    if (url.pathname.startsWith('/auth/v1/')) return route.fulfill({ status: 204 });
    reads.push(user);
    return reply(route, user);
  });
  const openTab = async (address = path) => {
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', (error) => console.error(error));
    await page.goto(ORIGIN + address);
    await page.addScriptTag({ content: script });
    return page;
  };
  // The second tab only changes the account. The first one shows the page.
  const otherTab = await openTab();
  await otherTab.evaluate(() => window.workspace.signIn('reader-a'));
  if (link?.requestedHere) await otherTab.evaluate(() => window.workspace.requestReset());
  const page = await openTab(link?.address);
  await beforeOpen?.(page);
  await page.evaluate(() => window.workspace.open());
  return { context, page, otherTab, reads };
}

async function change(page: Page, otherTab: Page, action: 'signIn' | 'signOut' | 'refresh', expected: string) {
  await page.evaluate(() => { window.workspace.shown.length = 0; });
  if (action === 'signIn') await otherTab.evaluate(() => window.workspace.signIn('reader-b'));
  if (action === 'signOut') await otherTab.evaluate(() => window.workspace.signOut());
  if (action === 'refresh') await otherTab.evaluate(() => window.workspace.refresh());
  await page.waitForFunction((entry) => window.workspace.accounts.includes(entry), expected);
}

async function assertNothingLeftFromFirstAccount(page: Page) {
  const kept = await page.evaluate(async () => ({
    screen: document.body.innerText,
    shown: window.workspace.shown.join('\n'),
    memory: window.workspace.memory(),
    offlineCopy: await window.workspace.offlineCopy(),
  }));
  for (const [place, text] of Object.entries(kept)) {
    assert.doesNotMatch(text, /(Report for|Judged by) reader-a/, `The first account's report is still in: ${place}`);
  }
}

test('a report still loading when another account signs in is read again for that account', async () => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { context, page, otherTab, reads } = await openAs('/reports/shared', async (route, user) => {
    if (user === 'reader-a') await held;
    // The browser may already have dropped the first account's request.
    await route.fulfill({ json: reportFor(user) }).catch(() => {});
  });
  await page.locator(LOADING).waitFor({ state: 'attached' });
  await change(page, otherTab, 'signIn', 'SIGNED_IN:reader-b');
  await page.getByRole('heading', { name: 'Report for reader-b' }).waitFor();
  release();
  await page.waitForTimeout(500);
  assert.ok(await page.getByRole('heading', { name: 'Report for reader-b' }).isVisible());
  await assertNothingLeftFromFirstAccount(page);
  assert.deepEqual(reads, ['reader-a', 'reader-b']);
  await context.close();
});

test('a report still loading becomes unavailable when the next account cannot open it', async () => {
  const { context, page, otherTab, reads } = await openAs('/reports/shared', async (route, user) => {
    if (user === 'reader-b') await route.fulfill({ status: 404, json: { detail: 'Report not found' } });
  });
  await page.locator(LOADING).waitFor({ state: 'attached' });
  await change(page, otherTab, 'signIn', 'SIGNED_IN:reader-b');
  await page.getByRole('heading', { name: UNAVAILABLE }).waitFor();
  await page.waitForTimeout(500);
  await assertNothingLeftFromFirstAccount(page);
  assert.deepEqual(reads, ['reader-a', 'reader-b']);
  assert.deepEqual(await page.evaluate(() => window.workspace.redirects), []);
  await context.close();
});

test('an open report leaves the screen when another account signs in', async () => {
  const { context, page, otherTab, reads } = await openAs('/reports/shared', (route, user) => (
    user === 'reader-a'
      ? route.fulfill({ json: reportFor(user) })
      : route.fulfill({ status: 404, json: { detail: 'Report not found' } })
  ));
  await page.getByRole('heading', { name: 'Report for reader-a' }).waitFor();
  await change(page, otherTab, 'signIn', 'SIGNED_IN:reader-b');
  await page.getByRole('heading', { name: UNAVAILABLE }).waitFor();
  await assertNothingLeftFromFirstAccount(page);
  assert.deepEqual(reads, ['reader-a', 'reader-b']);
  await context.close();
});

test('signing out while a report loads goes to sign-in without another read', async () => {
  const { context, page, otherTab, reads } = await openAs('/reports/shared', () => {});
  await page.locator(LOADING).waitFor({ state: 'attached' });
  await change(page, otherTab, 'signOut', 'SIGNED_OUT:');
  await page.getByRole('heading', { name: 'Sign in to review saved intelligence' }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.workspace.redirects), ['/auth/signin?next=%2Freports%2Fshared']);
  assert.equal(await page.evaluate(() => window.workspace.memory()), '[]');
  assert.deepEqual(reads, ['reader-a']);
  await context.close();
});

test('a token refresh for the same account keeps the running read and the open report', async () => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { context, page, otherTab, reads } = await openAs('/reports/shared', async (route, user) => {
    await held;
    await route.fulfill({ json: reportFor(user) });
  });
  await page.locator(LOADING).waitFor({ state: 'attached' });
  await change(page, otherTab, 'refresh', 'TOKEN_REFRESHED:reader-a');
  release();
  const heading = page.getByRole('heading', { name: 'Report for reader-a' });
  await heading.waitFor();
  const opened = await heading.elementHandle();
  await page.evaluate(() => { window.workspace.accounts.length = 0; });
  await change(page, otherTab, 'refresh', 'TOKEN_REFRESHED:reader-a');
  await page.waitForTimeout(500);
  assert.ok(await opened!.evaluate((element) => element.isConnected), 'The open report was rebuilt');
  assert.match(await page.evaluate(() => window.workspace.memory()), /Report for reader-a/);
  assert.match(await page.evaluate(() => window.workspace.offlineCopy()), /Report for reader-a/);
  assert.deepEqual(reads, ['reader-a']);
  await context.close();
});

test('analytics still loading when another account signs in is read again for that account', async () => {
  const { context, page, otherTab, reads } = await openAs('/analytics', async (route, user) => {
    if (user === 'reader-b') await route.fulfill({ status: 404, json: { detail: 'Not found' } });
  });
  await page.getByRole('heading', { name: 'Preparing operations metrics' }).waitFor();
  await change(page, otherTab, 'signIn', 'SIGNED_IN:reader-b');
  await page.getByRole('alert').getByText('Operations metrics are not available right now').waitFor();
  assert.deepEqual(reads, ['reader-a', 'reader-b']);
  await context.close();
});

test('typed generation details survive a token refresh and are gone for another account', async () => {
  const { context, page, otherTab } = await openAs('/generate', () => {});
  const target = page.getByLabel('Target', { exact: true });
  await target.fill('Internal ERP');
  await change(page, otherTab, 'refresh', 'TOKEN_REFRESHED:reader-a');
  await page.waitForTimeout(300);
  assert.equal(await target.inputValue(), 'Internal ERP');
  await change(page, otherTab, 'signIn', 'SIGNED_IN:reader-b');
  await page.waitForFunction(() => document.querySelector<HTMLInputElement>('#tool_name')?.value === '');
  await context.close();
});

const RESET = '/auth/reset-password';

for (const [state, address, requestedHere] of [
  ['expired', `${RESET}?error=access_denied&error_code=otp_expired#error=access_denied&error_code=otp_expired`, true],
  ['already used', `${RESET}?code=used`, true],
  ['requested in another browser', `${RESET}?code=unused`, false],
] as const) {
  test(`a recovery link that was ${state} does not offer to change the signed-in account's password`, async () => {
    const { context, page } = await openAs(RESET, () => {}, { address, requestedHere });
    await page.getByRole('heading', { name: 'Recovery link unavailable' }).waitFor();
    await page.waitForTimeout(300);
    assert.equal(await page.locator('input[type="password"]').count(), 0);
    assert.doesNotMatch(await page.evaluate(() => window.workspace.shown.join('\n')), /Choose a new password/);
    await context.close();
  });
}

test('a working recovery link opens the password form for its own account', async () => {
  const { context, page } = await openAs(RESET, () => {}, { address: `${RESET}?code=unused`, requestedHere: true });
  await page.getByRole('heading', { name: 'Choose a new password' }).waitFor();
  const accounts = await page.evaluate(() => window.workspace.accounts);
  assert.ok(accounts.includes('PASSWORD_RECOVERY:reader-b'));
  assert.ok(accounts.every((entry) => entry.endsWith(':reader-b')), accounts.join(', '));
  assert.equal(new URL(page.url()).search, '');
  await context.close();
});

test('a working recovery link still opens the form when its address comes back before the page is ready', async () => {
  const address = `${RESET}?code=unused`;
  const { context, page } = await openAs(RESET, () => {}, { address, requestedHere: true }, async (tab) => {
    await tab.waitForFunction(() => window.workspace.accounts.includes('PASSWORD_RECOVERY:reader-b'));
    await tab.evaluate((link) => history.replaceState(history.state, '', link), address);
  });
  await page.getByRole('heading', { name: 'Choose a new password' }).waitFor();
  await page.waitForTimeout(300);
  assert.ok(await page.getByRole('heading', { name: 'Choose a new password' }).isVisible());
  assert.equal(new URL(page.url()).search, '?code=unused');
  await context.close();
});

test('the password form and its confirmation name the account they apply to', async () => {
  const changedFor: string[] = [];
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { context, page, otherTab } = await openAs(RESET, () => {}, { address: `${RESET}?code=unused`, requestedHere: true });
  await context.route('**/auth/v1/user', async (route) => {
    const user = (route.request().headers().authorization ?? '').replace('Bearer token-', '');
    changedFor.push(user);
    await held;
    await route.fulfill({ json: session(user).user });
  });
  const signIn = async (user: string) => {
    await page.evaluate(() => { window.workspace.accounts.length = 0; });
    await otherTab.evaluate((name) => window.workspace.signIn(name), user);
    await page.waitForFunction((entry) => window.workspace.accounts.includes(entry), `SIGNED_IN:${user}`);
  };
  const form = (user: string) => page.getByText(`This changes the password for ${user}@example.test.`);
  await form('reader-b').waitFor();
  await signIn('reader-a');
  await form('reader-a').waitFor();
  await signIn('reader-b');
  await form('reader-b').waitFor();

  await page.getByLabel('New password', { exact: true }).fill('Correct-Horse-9-Battery');
  await page.getByLabel('Confirm new password').fill('Correct-Horse-9-Battery');
  await page.getByRole('button', { name: 'Update password' }).click();
  await page.getByRole('button', { name: 'Updating password…' }).waitFor();
  await signIn('reader-a');
  await page.waitForTimeout(300);
  assert.ok(await form('reader-b').isVisible(), 'The form names another account while the password is changing');

  release();
  const confirmation = page.getByText('Your password was changed for reader-b@example.test.');
  await confirmation.waitFor();
  await signIn('reader-a');
  await page.waitForTimeout(300);
  assert.ok(await confirmation.isVisible());
  assert.deepEqual(changedFor, ['reader-b']);
  await context.close();
});
