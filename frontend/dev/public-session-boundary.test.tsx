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
import SignIn from '../src/app/auth/signin/page';
import SignUp from '../src/app/auth/signup/page';
import ForgotPassword from '../src/app/auth/forgot-password/page';
import ResetPassword from '../src/app/auth/reset-password/page';
import { passwordPolicySummary } from '../src/lib/password-policy';
import { SAMPLE_REPORT } from '../src/lib/sample-report';

import {
  AuthContext,
  AuthProvider,
  subscribeToAuthSession,
  type AuthContextType,
} from '../src/contexts/auth-context';
import {
  Navigation,
  NavigationSessionActions,
  isPublicEntryRoute,
} from '../src/components/layout/navigation';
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
  for (const pathname of ['/sampled', '/sample-extra', '/sample/extra', '/authentic']) {
    assert.equal(isPublicEntryRoute(pathname), false);
    const { desktopHtml, mobileHtml } = renderNavigation({ pathname, loading: true, user: null });
    for (const html of [desktopHtml, mobileHtml]) {
      assert.match(html, /Resolving account session/);
      assert.doesNotMatch(html, />Sign in<\/a>/);
    }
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

function renderLanding() {
  return renderToStaticMarkup(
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
}

function findAnchorTagsByHref(html: string, href: string): string[] {
  const escapedHref = href.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return Array.from(
    html.matchAll(new RegExp(`<a\\b[^>]*href="${escapedHref}"[^>]*>[\\s\\S]*?<\\/a>`, 'g')),
    (match) => match[0],
  );
}

function stripTags(html: string): string {
  return html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

test('public landing footer renders wrapping sibling portfolio and Security & GRC Notes links safely', () => {
  const html = renderLanding();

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

test('public landing drops the numbered steps grid and binds S1/S3 source links to /sample targets', () => {
  const landingHtml = renderLanding();
  const sampleHtml = renderToStaticMarkup(<SampleReport />);

  assert.doesNotMatch(landingHtml, /<ol\b/);
  assert.doesNotMatch(landingHtml, /\bStep\s*0?[123]\b/i);
  assert.doesNotMatch(landingHtml, />\s*0[123]\s*</);
  assert.doesNotMatch(landingHtml, /<a\b[^>]*>(?:(?!<\/a>)[\s\S])*<a\b/);

  assert.ok(findAnchorTagsByHref(landingHtml, '/sample').length >= 1, 'Expected /sample link on landing');
  assert.ok(findAnchorTagsByHref(landingHtml, '/auth/signin').length >= 1, 'Expected /auth/signin link on landing');
  assert.equal(findAnchorTagsByHref(landingHtml, '/auth/signup').length, 1, 'Expected one /auth/signup entry link on landing');

  const sourceBindings = [
    { id: 'S1', domain: 'cobaltstrike.com', otherDomain: 'cisa.gov' },
    { id: 'S3', domain: 'cisa.gov', otherDomain: 'cobaltstrike.com' },
  ] as const;

  for (const { id, domain, otherDomain } of sourceBindings) {
    const record = SAMPLE_REPORT.web_sources.find((source) => source.source_id === id);
    assert.equal(record?.domain, domain, `Expected ${id} in SAMPLE_REPORT to be ${domain}`);

    const previewLinks = findAnchorTagsByHref(landingHtml, `/sample#source-${id}`);
    assert.equal(previewLinks.length, 1, `Expected one distinct /sample#source-${id} link in landing preview`);
    const linkText = stripTags(previewLinks[0]);
    assert.ok(linkText.includes(domain), `Expected /sample#source-${id} link to label ${domain}`);
    assert.ok(!linkText.includes(otherDomain), `Expected /sample#source-${id} link not to mix ${otherDomain}`);

    const target = sampleHtml.match(new RegExp(`<li\\b[^>]*id="source-${id}"[^>]*>[\\s\\S]*?<\\/li>`));
    assert.ok(target, `Expected /sample to render id="source-${id}" target`);
    assert.ok(stripTags(target[0]).includes(domain), `Expected #source-${id} target to render ${domain}`);
  }
});

test('public /sample collapses inspection guidance into one native details/summary while keeping report numbering intact', () => {
  const sampleHtml = renderToStaticMarkup(<SampleReport />);

  const detailsBlocks = Array.from(sampleHtml.matchAll(/<details\b[^>]*>[\s\S]*?<\/details>/g), (match) => match[0]);
  assert.equal(detailsBlocks.length, 1, 'Expected /sample inspection guidance in one native <details> element');

  const [inspectionDetails] = detailsBlocks;
  assert.doesNotMatch(inspectionDetails, /^<details\b[^>]*\bopen(?:\s*=|\s|>)/, 'Expected sample inspection <details> to start collapsed');

  const summaryMatch = inspectionDetails.match(/<summary\b[^>]*>([\s\S]*?)<\/summary>/);
  assert.ok(summaryMatch, 'Expected native <summary> inside sample inspection <details>');
  assert.match(stripTags(summaryMatch[1]), /What to inspect in this sample/);

  const detailsBody = inspectionDetails.replace(/<summary\b[^>]*>[\s\S]*?<\/summary>/, '');
  for (const topic of ['Claim-to-source binding', 'Detection & triage starter', 'Separate gate & human review']) {
    assert.match(detailsBody, new RegExp(`<h3\\b[^>]*>${topic.replaceAll('&', '&amp;')}<\\/h3>`));
  }

  assert.ok(sampleHtml.includes('id="report-section-executive-summary"'), 'Expected sample report narrative to remain rendered');
  const preNarrativeHtml = sampleHtml.split('id="report-section-executive-summary"')[0];
  assert.doesNotMatch(preNarrativeHtml, /<ol\b/);
  assert.doesNotMatch(preNarrativeHtml, />\s*0[123]\s*</);
  assert.doesNotMatch(inspectionDetails, /<ol\b/);
  assert.doesNotMatch(inspectionDetails, />\s*0[123]\s*</);

  assert.match(sampleHtml, /<ol\b[^>]*>[\s\S]*?Investigate process injection[\s\S]*?<\/ol>/);
});

function renderAuthScreen(
  element: React.ReactElement,
  authOverrides: Partial<AuthContextType> = {},
) {
  return renderToStaticMarkup(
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
      <AuthContext.Provider value={makeAuthValue({ loading: false, user: null, ...authOverrides })}>
        {element}
      </AuthContext.Provider>
    </AppRouterContext.Provider>,
  );
}

function extractHeadings(html: string, level: 1 | 2): string[] {
  return Array.from(
    html.matchAll(new RegExp(`<h${level}\\b[^>]*>([\\s\\S]*?)<\\/h${level}>`, 'g')),
    (match) => stripTags(match[1]),
  );
}

function assertSingleTaskHeading(html: string, expectedTitle: string) {
  assert.deepEqual(
    extractHeadings(html, 1),
    [expectedTitle],
    `Expected a single task <h1> "${expectedTitle}"`,
  );
}

function assertNoAuthPromotion(html: string) {
  assert.doesNotMatch(
    html,
    /data-testid="auth-trust-signals"|Source-backed threat intelligence|Source-first analysis|Saved review queue|Private workspace|Analyst access|Account recovery|Account verification|Open your workspace|Create your workspace/,
    'Expected account screens to omit promotional chrome and ornamental eyebrows',
  );
}

function assertSubmitButtonLabel(html: string, expectedLabel: string) {
  const submitMatch = html.match(/<button\b[^>]*type="submit"[^>]*>([\s\S]*?)<\/button>/);
  assert.ok(submitMatch, 'Expected a submit button inside the form');
  assert.equal(stripTags(submitMatch[1]), expectedLabel);
}

function assertLinkedPasswordPolicy(html: string) {
  const passwordInputMatch = html.match(/<input\b[^>]*\bid="password"[^>]*>/);
  assert.ok(passwordInputMatch, 'Expected #password input to render');
  const passwordInput = passwordInputMatch[0];
  assert.match(passwordInput, /\bautocomplete="new-password"/i);

  const describedByMatch = passwordInput.match(/\baria-describedby="([^"]+)"/);
  assert.ok(describedByMatch, 'Expected #password input to associate password policy via aria-describedby');

  const describedElements = describedByMatch[1]
    .trim()
    .split(/\s+/)
    .map((id) => {
      const escapedId = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return html.match(new RegExp(`<([a-z0-9]+)\\b[^>]*\\bid="${escapedId}"[^>]*>([\\s\\S]*?)<\\/\\1>`, 'i'));
    })
    .filter((match): match is RegExpMatchArray => Boolean(match));

  assert.ok(describedElements.length >= 1, 'Expected aria-describedby to resolve to a rendered element');
  const policyElement = describedElements[0][0];
  assert.doesNotMatch(policyElement, /\b(?:hidden|sr-only)\b/, 'Expected password policy text to stay visibly rendered');
  assert.ok(
    stripTags(policyElement).includes(passwordPolicySummary),
    'Expected aria-describedby target to render passwordPolicySummary',
  );

  const occurrences = html.split(passwordPolicySummary).length - 1;
  assert.equal(occurrences, 1, 'Expected passwordPolicySummary to appear once without duplication');
  assert.doesNotMatch(
    html,
    /12\+\s*characters|Use at least 12 characters with lowercase, uppercase/i,
    'Expected no duplicate password policy wording in placeholders or intro copy',
  );
}

test('sign-in renders a single task heading, form controls, recovery links, and a post-form /sample link without promotion', () => {
  const html = renderAuthScreen(<SignIn />);

  assert.match(html, /data-surface="auth-entry"/);
  assertSingleTaskHeading(html, 'Sign in');
  assertNoAuthPromotion(html);

  assert.match(html, /<label\b[^>]*for="email"[^>]*>Email<\/label>/);
  assert.match(html, /<input\b[^>]*\bid="email"[^>]*\btype="email"[^>]*\brequired(?:\s|=|>|\/)/);
  assert.match(html, /<label\b[^>]*for="password"[^>]*>Password<\/label>/);
  assert.match(html, /<input\b[^>]*\bid="password"[^>]*\btype="password"[^>]*\bautocomplete="current-password"[^>]*\brequired(?:\s|=|>|\/)/i);
  assertSubmitButtonLabel(html, 'Sign in');

  const forgotLinks = findAnchorTagsByHref(html, '/auth/forgot-password');
  assert.equal(forgotLinks.length, 1, 'Expected one password recovery link on sign-in');
  assert.equal(stripTags(forgotLinks[0]), 'Forgot password?');

  assert.equal(findAnchorTagsByHref(html, '/auth/signup').length, 1, 'Expected one sign-up link on sign-in');

  const sampleLinks = findAnchorTagsByHref(html, '/sample');
  assert.equal(sampleLinks.length, 1, 'Expected one low-key /sample link on sign-in');
  const formCloseIndex = html.indexOf('</form>');
  const sampleLinkIndex = html.indexOf('href="/sample"');
  assert.ok(formCloseIndex !== -1 && sampleLinkIndex > formCloseIndex, 'Expected /sample link after the sign-in form fields');
});

test('sign-up renders a single task heading, persistently linked visible password policy, and post-form /sample link without promotion', () => {
  const html = renderAuthScreen(<SignUp />);

  assert.match(html, /data-surface="auth-entry"/);
  assertSingleTaskHeading(html, 'Sign up');
  assertNoAuthPromotion(html);

  assert.match(html, /<input\b[^>]*\bid="name"[^>]*\btype="text"[^>]*\brequired(?:\s|=|>|\/)/);
  assert.match(html, /<input\b[^>]*\bid="email"[^>]*\btype="email"[^>]*\brequired(?:\s|=|>|\/)/);
  assert.match(html, /<input\b[^>]*\bid="confirmPassword"[^>]*\btype="password"[^>]*\brequired(?:\s|=|>|\/)/);
  assertLinkedPasswordPolicy(html);
  assertSubmitButtonLabel(html, 'Create account');

  assert.equal(findAnchorTagsByHref(html, '/auth/signin').length, 1, 'Expected one sign-in link on sign-up');

  const sampleLinks = findAnchorTagsByHref(html, '/sample');
  assert.equal(sampleLinks.length, 1, 'Expected one low-key /sample link on sign-up');
  const formCloseIndex = html.indexOf('</form>');
  const sampleLinkIndex = html.indexOf('href="/sample"');
  assert.ok(formCloseIndex !== -1 && sampleLinkIndex > formCloseIndex, 'Expected /sample link after the sign-up form fields');
});

test('forgot-password renders a direct recovery task without promotional chrome or /sample links', () => {
  const html = renderAuthScreen(<ForgotPassword />);

  assert.match(html, /data-surface="auth-entry"/);
  assertSingleTaskHeading(html, 'Reset your password');
  assertNoAuthPromotion(html);

  assert.match(html, /<input\b[^>]*\bid="email"[^>]*\btype="email"[^>]*\brequired(?:\s|=|>|\/)/);
  assertSubmitButtonLabel(html, 'Send recovery link');
  assert.equal(findAnchorTagsByHref(html, '/auth/signin').length, 1, 'Expected return-to-sign-in link on forgot-password');
  assert.equal(findAnchorTagsByHref(html, '/sample').length, 0, 'Expected no /sample marketing link on forgot-password');
});

test('ready reset-password renders a direct recovery heading and persistently linked visible password policy without marketing', () => {
  const recoveryUser = {
    id: 'recovery-user',
    email: 'analyst@example.com',
  } as unknown as User;
  const html = renderAuthScreen(<ResetPassword />, { loading: false, user: recoveryUser });

  assert.match(html, /data-surface="auth-entry"/);
  assertSingleTaskHeading(html, 'Choose a new password');
  assertNoAuthPromotion(html);

  assertLinkedPasswordPolicy(html);
  assert.match(html, /<input\b[^>]*\bid="confirmPassword"[^>]*\btype="password"[^>]*\brequired(?:\s|=|>|\/)/);
  assertSubmitButtonLabel(html, 'Update password');
  assert.equal(findAnchorTagsByHref(html, '/auth/signin').length, 1, 'Expected return-to-sign-in link on ready reset');
  assert.equal(findAnchorTagsByHref(html, '/sample').length, 0, 'Expected no /sample marketing link on ready reset');
});

test('unavailable reset-password notice renders a direct unavailable state with link to request a new recovery link and no marketing', () => {
  const html = renderAuthScreen(<ResetPassword />, { loading: false, user: null });

  assert.match(html, /data-surface="auth-entry"/);
  assertSingleTaskHeading(html, 'Recovery link unavailable');
  assertNoAuthPromotion(html);

  assert.doesNotMatch(html, /<form\b/, 'Expected unavailable recovery state not to render a password form');
  assert.match(html, /This link has expired or is invalid\./);
  assert.match(html, /Request a new recovery link and open it in this browser\./);
  assert.doesNotMatch(
    html,
    /restart the secure reset flow|This recovery link is invalid or expired|bg-blue-50/,
    'Expected concise non-repetitive unavailable recovery guidance without redundant notice framing',
  );
  const retryLinks = findAnchorTagsByHref(html, '/auth/forgot-password');
  assert.equal(retryLinks.length, 1, 'Expected one link to request a new recovery link');
  assert.equal(stripTags(retryLinks[0]), 'Request a new link');
  assert.equal(findAnchorTagsByHref(html, '/sample').length, 0, 'Expected no /sample marketing link on unavailable recovery notice');
});
