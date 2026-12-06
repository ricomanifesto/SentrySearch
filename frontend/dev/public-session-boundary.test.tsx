import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { User } from '@supabase/supabase-js';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import Landing from '../src/app/page';
import SampleReport from '../src/app/sample/page';

import {
  AuthContext,
  AuthProvider,
  subscribeToAuthSession,
  type AuthContextType,
} from '../src/contexts/AuthContext';
import {
  Navigation,
  NavigationSessionActions,
  isPublicEntryRoute,
} from '../src/components/layout/Navigation';
import { resetSupabaseClientCache } from '../src/lib/supabase';

const noopAuthAction = async () => ({ error: null });

function makeAuthValue(overrides: Partial<AuthContextType> = {}): AuthContextType {
  return {
    user: null,
    loading: false,
    signUp: noopAuthAction,
    signIn: noopAuthAction,
    requestPasswordReset: noopAuthAction,
    updatePassword: noopAuthAction,
    signOut: noopAuthAction,
    ...overrides,
  };
}

function renderNavigation({
  pathname,
  loading,
  user = null,
  initialMobileMenuOpen = true,
}: {
  pathname: string;
  loading: boolean;
  user?: User | null;
  initialMobileMenuOpen?: boolean;
}) {
  const html = renderToStaticMarkup(
    <PathnameContext.Provider value={pathname}>
      <AuthContext.Provider value={makeAuthValue({ loading, user })}>
        <Navigation initialMobileMenuOpen={initialMobileMenuOpen} />
      </AuthContext.Provider>
    </PathnameContext.Provider>,
  );
  const [desktopHtml, mobileHtml = ''] = html.split('<div id="mobile-navigation"');
  return { html, desktopHtml, mobileHtml };
}

test('public entry routes classify landing, sample, and auth paths without matching workspace routes', () => {
  for (const route of ['/', '/sample', '/auth/signin', '/auth/signup', '/auth/forgot-password', '/auth/reset-password']) {
    assert.equal(isPublicEntryRoute(route), true, `Expected ${route} to be a public entry route`);
  }
  for (const route of ['/dashboard', '/reports', '/reports/abc', '/analytics', '/export', '/generate', '/settings', '/search', null, undefined]) {
    assert.equal(isPublicEntryRoute(route), false, `Expected ${String(route)} to be a workspace route`);
  }
});

test('public entry routes show Sign in and Sign up in desktop and mobile while session resolves, with logo linked to root', () => {
  for (const pathname of ['/', '/sample', '/auth/signin']) {
    const { desktopHtml, mobileHtml } = renderNavigation({ pathname, loading: true, user: null });

    assert.match(desktopHtml, /href="\/auth\/signin"[^>]*>Sign in<\/a>/);
    assert.match(desktopHtml, /href="\/auth\/signup"[^>]*>Sign up<\/a>/);
    assert.doesNotMatch(desktopHtml, /Resolving account session|Resolving workspace session/);

    assert.match(mobileHtml, /href="\/auth\/signin"[^>]*>Sign in<\/a>/);
    assert.match(mobileHtml, /href="\/auth\/signup"[^>]*>Sign up<\/a>/);
    assert.doesNotMatch(mobileHtml, /Resolving account session|Resolving workspace session/);

    // Brand link points to '/' instead of '/auth/signin' or '/sample' while resolving.
    assert.match(desktopHtml, /<a[^>]*href="\/"[^>]*>[\s\S]*?SentrySearch<\/span><\/a>/);
  }
});

test('resolved authenticated session on /sample renders workspace controls instead of public auth links', () => {
  const analyst = {
    id: 'user-1',
    email: 'analyst@example.com',
    user_metadata: { name: 'Dana Analyst' },
  } as unknown as User;

  const { desktopHtml, mobileHtml } = renderNavigation({
    pathname: '/sample',
    loading: false,
    user: analyst,
  });

  assert.match(desktopHtml, /aria-label="Account access"/);
  assert.doesNotMatch(desktopHtml, /Workspace access/);
  assert.match(desktopHtml, /Dana Analyst/);
  assert.match(desktopHtml, /aria-label="Sign out"/);
  assert.doesNotMatch(desktopHtml, />Sign in<|>Sign up<|Resolving account session|Resolving workspace session/);
  assert.match(desktopHtml, /<a[^>]*href="\/dashboard"[^>]*>[\s\S]*?SentrySearch<\/span><\/a>/);

  assert.match(mobileHtml, /Account access/);
  assert.doesNotMatch(mobileHtml, /Workspace access/);
  assert.match(mobileHtml, /Sign out/);
  assert.doesNotMatch(mobileHtml, />Sign in<|>Sign up<|Resolving account session|Resolving workspace session/);
});

test('workspace shell routes keep the loading status in desktop and mobile without flashing public auth controls', () => {
  const defaultActionsHtml = renderToStaticMarkup(
    <NavigationSessionActions loading={true} onSignOut={() => undefined} />,
  );
  assert.match(defaultActionsHtml, /role="status"/);
  assert.match(defaultActionsHtml, /aria-label="Resolving account session"/);
  assert.doesNotMatch(defaultActionsHtml, /Sign in|Sign up/);

  for (const pathname of ['/dashboard', '/reports', '/settings']) {
    const { desktopHtml, mobileHtml } = renderNavigation({ pathname, loading: true, user: null });

    assert.match(desktopHtml, /role="status"/);
    assert.match(desktopHtml, /aria-label="Resolving account session"/);
    assert.doesNotMatch(desktopHtml, /Sign in|Sign up/);
    assert.match(desktopHtml, new RegExp(`<a[^>]*href="${pathname}"[^>]*>[\\s\\S]*?SentrySearch</span></a>`));

    assert.match(mobileHtml, /role="status"/);
    assert.match(mobileHtml, /aria-label="Resolving account session"/);
    assert.doesNotMatch(mobileHtml, /Sign in|Sign up/);
  }
});

test('AuthProvider initial SSR loading state paints public entry links on / and /sample but loading status on /dashboard', () => {
  const prevUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const prevKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://example.supabase.co';
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = 'anon-test-key';
  resetSupabaseClientCache();

  try {
    for (const publicPath of ['/', '/sample']) {
      const html = renderToStaticMarkup(
        <PathnameContext.Provider value={publicPath}>
          <AuthProvider>
            <Navigation />
          </AuthProvider>
        </PathnameContext.Provider>,
      );
      assert.match(html, /href="\/auth\/signin"[^>]*>Sign in<\/a>/);
      assert.match(html, /href="\/auth\/signup"[^>]*>Sign up<\/a>/);
      assert.doesNotMatch(html, /Resolving account session|Resolving workspace session/);
    }

    const dashboardHtml = renderToStaticMarkup(
      <PathnameContext.Provider value="/dashboard">
        <AuthProvider>
          <Navigation />
        </AuthProvider>
      </PathnameContext.Provider>,
    );
    assert.match(dashboardHtml, /aria-label="Resolving account session"/);
    assert.doesNotMatch(dashboardHtml, /Sign in|Sign up/);
  } finally {
    resetSupabaseClientCache();
    if (prevUrl === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    else process.env.NEXT_PUBLIC_SUPABASE_URL = prevUrl;
    if (prevKey === undefined) delete process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    else process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = prevKey;
  }
});

test('subscribeToAuthSession recovers cleanly when getSession rejects', async () => {
  const users: Array<User | null> = [];
  const loadings: boolean[] = [];

  const { initialSession, unsubscribe } = subscribeToAuthSession(
    {
      auth: {
        getSession: async () => {
          throw new Error('Malformed session storage');
        },
        onAuthStateChange: () => ({
          data: { subscription: { unsubscribe: () => undefined } },
        }),
      },
    },
    {
      onUserChange: (u) => users.push(u),
      onLoadingChange: (l) => loadings.push(l),
    },
  );

  await initialSession;
  unsubscribe();

  assert.deepEqual(users, [null]);
  assert.deepEqual(loadings, [false]);
});

test('subscribeToAuthSession clears user and settles loading when getSession returns an error payload', async () => {
  const users: Array<User | null> = [];
  const loadings: boolean[] = [];
  const staleUser = { id: 'stale-user', email: 'stale@example.com' } as unknown as User;

  const { initialSession, unsubscribe } = subscribeToAuthSession(
    {
      auth: {
        getSession: async () => ({
          data: { session: { user: staleUser } },
          error: new Error('Invalid refresh token'),
        }),
        onAuthStateChange: () => ({
          data: { subscription: { unsubscribe: () => undefined } },
        }),
      },
    },
    {
      onUserChange: (u) => users.push(u),
      onLoadingChange: (l) => loadings.push(l),
    },
  );

  await initialSession;
  unsubscribe();

  assert.deepEqual(users, [null]);
  assert.deepEqual(loadings, [false]);
});

test('subscribeToAuthSession resolves an active session user and settles loading', async () => {
  const activeUser = { id: 'user-2', email: 'analyst@example.com' } as unknown as User;
  const users: Array<User | null> = [];
  const loadings: boolean[] = [];

  const { initialSession, unsubscribe } = subscribeToAuthSession(
    {
      auth: {
        getSession: async () => ({
          data: { session: { user: activeUser } },
          error: null,
        }),
        onAuthStateChange: () => ({
          data: { subscription: { unsubscribe: () => undefined } },
        }),
      },
    },
    {
      onUserChange: (u) => users.push(u),
      onLoadingChange: (l) => loadings.push(l),
    },
  );

  await initialSession;
  unsubscribe();

  assert.deepEqual(users, [activeUser]);
  assert.deepEqual(loadings, [false]);
});

test('subscribeToAuthSession skips state updates after unmount when getSession or auth listeners fire late', async () => {
  for (const mode of ['resolve', 'reject'] as const) {
    let settle!: () => void;
    let emitAuthChange!: (event: string, session: { user?: User | null } | null) => void;
    let unsubscribed = false;
    const users: Array<User | null> = [];
    const loadings: boolean[] = [];

    const { initialSession, unsubscribe } = subscribeToAuthSession(
      {
        auth: {
          getSession: () =>
            new Promise((resolve, reject) => {
              settle = () => {
                if (mode === 'resolve') {
                  resolve({ data: { session: { user: { id: 'u1' } as unknown as User } }, error: null });
                } else {
                  reject(new Error('Late failure'));
                }
              };
            }),
          onAuthStateChange: (callback) => {
            emitAuthChange = callback;
            return {
              data: {
                subscription: {
                  unsubscribe: () => {
                    unsubscribed = true;
                  },
                },
              },
            };
          },
        },
      },
      {
        onUserChange: (u) => users.push(u),
        onLoadingChange: (l) => loadings.push(l),
      },
    );

    unsubscribe();
    settle();
    emitAuthChange('SIGNED_IN', { user: { id: 'late' } as unknown as User });
    await initialSession;

    assert.equal(unsubscribed, true);
    assert.deepEqual(users, []);
    assert.deepEqual(loadings, []);
  }
});

test('README documents single-user account isolation instead of multi-tenant workspace tenancy', () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const readme = readFileSync(resolve(here, '../../README.md'), 'utf8');

  assert.match(readme, /private to the signed-in account/);
  assert.match(readme, /scopes every report query to the authenticated user/);
  assert.doesNotMatch(readme, /signed-in workspace/);
  assert.doesNotMatch(readme, /to its workspace/);
});

test('public landing footer renders wrapping sibling portfolio and Security & GRC Notes links safely', () => {
  const html = renderToStaticMarkup(
    <AppRouterContext.Provider
      value={{
        back() {},
        forward() {},
        refresh() {},
        push() {},
        replace() {},
        prefetch() {},
        bfcacheId: 'test',
      }}
    >
      <AuthContext.Provider value={makeAuthValue({ loading: false, user: null })}>
        <Landing />
      </AuthContext.Provider>
    </AppRouterContext.Provider>,
  );

  assert.match(html, /data-surface="landing"/);
  assert.match(html, /overflow-x-hidden/);
  assert.match(html, /<footer[^>]*>[\s\S]*<nav[^>]*aria-label="Portfolio and briefings"/);
  assert.match(html, /<ul[^>]*flex flex-wrap[^>]*>/);

  for (const [href, label] of [
    ['https://ricomanifesto.com/', 'ricomanifesto.com'],
    ['https://newsletter.ricomanifesto.com/', 'Security &amp; GRC Notes'],
    ['https://sentrydigest.ricomanifesto.com/', 'SentryDigest'],
    ['https://sentryinsight.ricomanifesto.com/', 'SentryInsight'],
    ['https://grcinsight.ricomanifesto.com/', 'GRCInsight'],
  ]) {
    const escapedHref = href.replaceAll('.', '\\.').replaceAll('/', '\\/');
    assert.match(
      html,
      new RegExp(`<a[^>]*href="${escapedHref}"[^>]*rel="noopener noreferrer"[^>]*>${label}<\\/a>`),
      `Expected landing footer link for ${label}`,
    );
  }
});

test('public /sample threat profile renders accessible Security & GRC Notes discovery alongside workspace handoff', () => {
  const html = renderToStaticMarkup(<SampleReport />);

  assert.match(html, /data-surface="sample-report"/);
  assert.match(html, /data-contract="Report\.SourceEvidence\.v1"/);
  assert.match(html, /overflow-x-hidden/);
  assert.match(html, /href="\/generate"/);
  assert.doesNotMatch(html, /href="\/auth\/signup"/);
  assert.match(
    html,
    /<aside[^>]*aria-labelledby="newsletter-discovery-heading"[^>]*class="[^"]*flex flex-col[^"]*sm:flex-row[^"]*"/,
  );
  assert.match(html, /<h2[^>]*id="newsletter-discovery-heading"[^>]*>Security &amp; GRC Notes<\/h2>/);
  assert.match(
    html,
    /<a[^>]*href="https:\/\/newsletter\.ricomanifesto\.com\/"[^>]*target="_blank"[^>]*rel="noopener noreferrer"[^>]*>[\s\S]*Read &amp; subscribe[\s\S]*to Security &amp; GRC Notes[\s\S]*<\/a>/,
  );
});
