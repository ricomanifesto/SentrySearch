import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import Landing from '../src/app/page';
import SampleReport from '../src/app/sample/page';
import ReportsPage from '../src/app/reports/page';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import { SourceEvidence } from '../src/components/report/source-evidence';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import { reportQueryFromSearchParams } from '../src/lib/report-query';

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

const layoutSource = readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
const globalsCss = readFileSync(new URL('../src/app/globals.css', import.meta.url), 'utf8');
const navSource = readFileSync(new URL('../src/components/layout/navigation.tsx', import.meta.url), 'utf8');
const landingSource = readFileSync(new URL('../src/app/page.tsx', import.meta.url), 'utf8');
const sampleSource = readFileSync(new URL('../src/app/sample/page.tsx', import.meta.url), 'utf8');
const authFrameSource = readFileSync(new URL('../src/components/auth/auth-frame.tsx', import.meta.url), 'utf8');
const signUpSource = readFileSync(new URL('../src/app/auth/signup/page.tsx', import.meta.url), 'utf8');
const reportsSource = readFileSync(new URL('../src/app/reports/page.tsx', import.meta.url), 'utf8');
const dashboardSource = readFileSync(new URL('../src/app/dashboard/page.tsx', import.meta.url), 'utf8');
const reportDetailSource = readFileSync(new URL('../src/app/reports/[id]/page.tsx', import.meta.url), 'utf8');
const generateSource = readFileSync(new URL('../src/app/generate/page.tsx', import.meta.url), 'utf8');
const sourceEvidenceSource = readFileSync(new URL('../src/components/report/source-evidence.tsx', import.meta.url), 'utf8');

test('shell loads Newsreader display serif alongside Inter sans, exposes skip link, and avoids bottom padding leak', () => {
  assert.match(layoutSource, /import\s*\{[^}]*\bNewsreader\b[^}]*\}\s*from\s*["']next\/font\/google["']/);
  assert.match(layoutSource, /variable:\s*["']--font-newsreader["']/);
  assert.match(layoutSource, /href="#main-content"/);
  assert.match(layoutSource, /<main\b[^>]*id="main-content"[^>]*tabIndex=\{-1\}/);
  assert.doesNotMatch(layoutSource, /<main[^>]*pb-8/);

  assert.match(globalsCss, /--font-display:\s*var\(--font-newsreader\)/);
  assert.match(globalsCss, /::selection\s*\{[\s\S]*var\(--selection-bg\)[\s\S]*var\(--selection-ink\)/);
  assert.doesNotMatch(globalsCss, /input\[type="search"\]::-webkit-search-cancel-button/);
});

test('navigation stays non-sticky at 56px height, prevents tablet overflow, closes on logo/resize, and guards Escape', () => {
  assert.doesNotMatch(navSource, /\bsticky\b/);
  assert.match(navSource, /flex h-14 justify-between/);
  assert.match(navSource, /key === 'Escape'/);
  assert.match(navSource, /event\.defaultPrevented/);
  assert.match(navSource, /event\.isComposing/);
  assert.match(navSource, /matchMedia\(['"]\(min-width: 1024px\)['"]\)/);
  assert.match(navSource, /onClick=\{\(\) => setMobileMenuOpen\(false\)\}/);
  assert.match(navSource, /hidden lg:ml-6 lg:flex/);
  assert.match(navSource, /hidden min-w-0 items-center space-x-1\.5 xl:flex/);
  assert.match(navSource, /hidden shrink-0 lg:flex/);
  assert.match(navSource, /lg:hidden/);
  assert.match(navSource, /\.current\?\.focus\(\)/);
  assert.doesNotMatch(navSource, /href="\/auth\/signup"[^>]*bg-zinc-950/);

  // Touched app surfaces do not render nested <main> landmarks inside RootLayout's <main>.
  for (const [label, src] of [
    ['reports', reportsSource],
    ['dashboard', dashboardSource],
    ['generate', generateSource],
    ['report-detail', reportDetailSource],
  ] as const) {
    assert.doesNotMatch(src, /<main\b/, `Expected ${label} not to nest a second <main> landmark`);
  }
});

test('landing fills the viewport above the footer, keeps one primary CTA + plain Sign in link, and opens sample onto sky on desktop', () => {
  assert.match(landingSource, /min-h-\[calc\(100dvh-var\(--nav-height\)-1px\)\]/);
  assert.match(landingSource, /<section className="landing-hero">/);
  assert.match(globalsCss, /\.landing-hero\s*\{\s*flex:\s*1 0 auto;\s*\}/);
  assert.match(globalsCss, /@media \(width >= 64rem\) and \(height <= 800px\)\s*\{[\s\S]*?\.landing-layout\s*\{/);
  assert.match(landingSource, /Look up a threat, then check the sources behind each finding before you write a detection\./);
  assert.match(landingSource, /font-display/);
  assert.match(landingSource, /bg-\[var\(--sheet-bg\)\]/);
  assert.match(landingSource, /lg:border-0 lg:bg-transparent/);
  assert.match(landingSource, /hover:border-l-\[var\(--accent-warm\)\]/);
  assert.doesNotMatch(landingSource, /Open sample report/);
  // Secondary Sign in on landing is a plain text link, not a boxed button.
  assert.doesNotMatch(landingSource, /href="\/auth\/signin"[^>]*border border-/);

  const html = renderToStaticMarkup(
    <AppRouterContext.Provider
      value={{ back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {}, bfcacheId: 'test' }}
    >
      <AuthContext.Provider value={makeAuthValue()}>
        <Landing />
      </AuthContext.Provider>
    </AppRouterContext.Provider>,
  );

  // Native fragment anchors from landing findings to sample sources remain direct <a> tags.
  assert.match(html, /<a\b[^>]*href="\/sample#source-S1"[^>]*>cobaltstrike\.com/);
  assert.match(html, /<a\b[^>]*href="\/sample#source-S3"[^>]*>cisa\.gov/);
  // Only one /sample CTA link on landing instead of duplicated hero + card footer CTAs.
  const sampleLinks = html.match(/href="\/sample"/g) ?? [];
  assert.equal(sampleLinks.length, 1, 'Expected a single /sample link on landing without duplicate card CTA');
});

test('auth uses open borderless mobile sky framing, tighter vertical rhythm, and proportioned desktop submit actions', () => {
  assert.match(authFrameSource, /font-display/);
  assert.match(authFrameSource, /border-0 bg-transparent p-0 sm:rounded-md sm:border/);
  assert.match(authFrameSource, /authFieldClass =[\s\S]*border-\[var\(--field-border\)\][\s\S]*placeholder:text-\[var\(--field-placeholder\)\][\s\S]*text-base/);
  assert.match(authFrameSource, /authPrimaryButtonClass =[\s\S]*rounded-md[\s\S]*sm:w-auto/);
  assert.doesNotMatch(authFrameSource, /rounded-2xl/);
  assert.match(signUpSource, /space-y-3/);

  assert.match(generateSource, /font-display/);
  assert.match(generateSource, /border-\[var\(--field-border\)\][\s\S]*placeholder:text-\[var\(--field-placeholder\)\]/);
  assert.match(generateSource, /rounded-md[\s\S]*sm:w-auto/);
});

test('sample page omits redundant metadata sublabels, avoids orphan dot separators, and focuses source items cleanly', () => {
  // Neither the sample notice nor page header is sticky.
  const preSplit = sampleSource.split('Intelligence narrative')[0];
  assert.doesNotMatch(preSplit, /\bsticky\b/);
  assert.doesNotMatch(sampleSource, /fade-up-3/);
  assert.match(sampleSource, /font-display/);
  assert.doesNotMatch(sampleSource, /Canonical report category|Canonical report classification|Open and inspect each source/);
  assert.doesNotMatch(sourceEvidenceSource, /<span aria-hidden="true">·<\/span>/);

  const sampleHtml = renderToStaticMarkup(<SampleReport />);
  assert.match(sampleHtml, /<li id="source-S3"[^>]*tabindex="-1"[^>]*scroll-mt-6/);

  const sourceHtml = renderToStaticMarkup(
    <SourceEvidence
      sources={SAMPLE_REPORT.web_sources}
      evidenceAdmissibility={{
        schema_version: '1',
        status: 'blocked',
        source_observations: [
          {
            source_id: 'S4',
            title: 'Tabletop training scenario',
            url: 'https://example.com/training',
            domain: 'example.com',
            purpose: 'excluded_non_operational',
            disposition: 'excluded',
            reason: 'Training material.',
            rule_id: 'source.training-scenario',
          },
        ],
        indicator_observations: [],
        blocking_findings: [],
        summary: { operationalSources: 3, excludedSources: 1 },
      }}
    />,
  );
  assert.match(sourceHtml, /<li id="source-S1"[^>]*tabindex="-1"[^>]*border-l-2/);
  assert.match(sourceHtml, /<li id="source-S4"[^>]*tabindex="-1"[^>]*scroll-mt-6/);
});

test('source-jump helper handles initial arrival without delayed focus stealing, clips at -22px, repeated jumps, and Back navigation', async () => {
  const {
    parseSourceHash,
    canSafelyFocusOnInitialArrival,
    focusSourceTarget,
  } = await import('../src/lib/source-jump');

  assert.equal(parseSourceHash('#source-S3'), 'source-S3');
  assert.equal(parseSourceHash('#source-S12'), 'source-S12');
  assert.equal(parseSourceHash('#source-S0'), null);
  assert.equal(parseSourceHash('#other'), null);
  assert.equal(parseSourceHash(''), null);

  type FakeEl = {
    id: string;
    dataset: Record<string, string | undefined>;
    top: number;
    bottom: number;
    focused: number;
    scrolled: Array<{ block: string; behavior: string }>;
    focus: (opts?: { preventScroll?: boolean }) => void;
    scrollIntoView: (opts?: { block?: string; behavior?: string }) => void;
    getBoundingClientRect: () => { top: number; bottom: number };
    setAttribute: (k: string, v: string) => void;
    removeAttribute: (k: string) => void;
  };

  const makeEl = (id: string, top: number, bottom: number): FakeEl => {
    const el: FakeEl = {
      id,
      dataset: {},
      top,
      bottom,
      focused: 0,
      scrolled: [],
      focus() {
        el.focused += 1;
      },
      scrollIntoView(opts = {}) {
        el.scrolled.push({ block: opts.block ?? 'start', behavior: opts.behavior ?? 'auto' });
        el.top = 24;
        el.bottom = 140;
      },
      getBoundingClientRect() {
        return { top: el.top, bottom: el.bottom };
      },
      setAttribute(k, v) {
        el.dataset[k] = v;
      },
      removeAttribute(k) {
        delete el.dataset[k];
      },
    };
    return el;
  };

  const body = { id: '' };
  const docEl = { id: '' };
  const otherButton = { id: 'nav-signin' };
  const s1 = makeEl('source-S1', 40, 160);
  const s3 = makeEl('source-S3', -22, 98);

  assert.equal(canSafelyFocusOnInitialArrival(body, body, docEl), true);
  assert.equal(canSafelyFocusOnInitialArrival(null, body, docEl), true);
  assert.equal(canSafelyFocusOnInitialArrival(s1, body, docEl), true);
  assert.equal(canSafelyFocusOnInitialArrival(otherButton, body, docEl), false);

  const elements = new Map<string, FakeEl>([
    ['source-S1', s1],
    ['source-S3', s3],
  ]);

  // Initial arrival from home where S3 was clipped at y=-22px and focus sits on body.
  const firstResult = focusSourceTarget('#source-S3', {
    getElementById: (id) => elements.get(id) ?? null,
    getActiveSources: () => Array.from(elements.values()).filter((e) => e.dataset['data-active-source'] === 'true'),
    activeElement: body,
    body,
    documentElement: docEl,
    viewportHeight: 844,
    mode: 'initial',
  });
  assert.equal(firstResult, 'focused');
  assert.equal(s3.scrolled.length, 1, 'Expected clipped S3 at y=-22px to scroll into full view');
  assert.equal(s3.focused, 1, 'Expected S3 to receive keyboard focus');
  assert.equal(s3.dataset['data-active-source'], 'true');

  // If the user already focused another control before mount ran, never steal focus OR yank scroll position.
  const s1Fresh = makeEl('source-S1', -22, 98);
  elements.set('source-S1', s1Fresh);
  const guardedResult = focusSourceTarget('#source-S1', {
    getElementById: (id) => elements.get(id) ?? null,
    getActiveSources: () => Array.from(elements.values()).filter((e) => e.dataset['data-active-source'] === 'true'),
    activeElement: otherButton,
    body,
    documentElement: docEl,
    viewportHeight: 844,
    mode: 'initial',
  });
  assert.equal(guardedResult, 'highlighted-only');
  assert.equal(s1Fresh.scrolled.length, 0, 'Must never scroll away from the reader when initial focus is already elsewhere');
  assert.equal(s1Fresh.focused, 0, 'Must never steal focus from another element on initial arrival');
  assert.equal(s1Fresh.dataset['data-active-source'], 'true');
  assert.equal(s3.dataset['data-active-source'], undefined);

  // Repeated jump to S3 re-focuses and activates S3.
  const repeatResult = focusSourceTarget('#source-S3', {
    getElementById: (id) => elements.get(id) ?? null,
    getActiveSources: () => Array.from(elements.values()).filter((e) => e.dataset['data-active-source'] === 'true'),
    activeElement: otherButton,
    body,
    documentElement: docEl,
    viewportHeight: 844,
    mode: 'navigate',
  });
  assert.equal(repeatResult, 'focused');
  assert.equal(s3.focused, 2);
  assert.equal(s3.dataset['data-active-source'], 'true');

  // Back to empty hash clears active indicator without throwing or stealing focus.
  const cleared = focusSourceTarget('', {
    getElementById: (id) => elements.get(id) ?? null,
    getActiveSources: () => Array.from(elements.values()).filter((e) => e.dataset['data-active-source'] === 'true'),
    activeElement: s3,
    body,
    documentElement: docEl,
    viewportHeight: 844,
    mode: 'navigate',
  });
  assert.equal(cleared, 'cleared');
  assert.equal(s3.dataset['data-active-source'], undefined);
});

test('bounded initial source visibility recheck recovers late -104px/-232px shifts without refocusing and stops on interaction, focus leave, hashchange, or unmount', async (t) => {
  const {
    recheckInitialSourceVisibility,
    scheduleInitialSourceRecheck,
  } = await import('../src/lib/source-jump');

  const sourceJumpFocusCode = readFileSync(
    new URL('../src/components/report/source-jump-focus.tsx', import.meta.url),
    'utf8',
  );
  assert.match(sourceJumpFocusCode, /scheduleInitialSourceRecheck/);
  assert.doesNotMatch(sourceJumpFocusCode, /setInterval|pushState|replaceState/);

  type FakeTarget = {
    id: string;
    top: number;
    bottom: number;
    focused: number;
    scrolled: Array<{ block?: string; behavior?: string }>;
    focus: (opts?: { preventScroll?: boolean }) => void;
    scrollIntoView: (opts?: { block?: 'start' | 'nearest'; behavior?: 'auto' }) => void;
    getBoundingClientRect: () => { top: number; bottom: number };
    setAttribute: (k: string, v: string) => void;
    removeAttribute: (k: string) => void;
  };

  const makeTarget = (id: string, top: number, bottom: number): FakeTarget => {
    const el: FakeTarget = {
      id,
      top,
      bottom,
      focused: 0,
      scrolled: [],
      focus() {
        el.focused += 1;
      },
      scrollIntoView(opts = {}) {
        el.scrolled.push(opts);
        el.top = 24;
        el.bottom = 140;
      },
      getBoundingClientRect() {
        return { top: el.top, bottom: el.bottom };
      },
      setAttribute() {},
      removeAttribute() {},
    };
    return el;
  };

  // Direct recheck guard cases
  const s3 = makeTarget('source-S3', -104, 16);
  assert.equal(
    recheckInitialSourceVisibility('#source-S3', {
      currentHash: '#source-S3',
      getElementById: (id) => (id === 'source-S3' ? s3 : null),
      activeElement: s3,
      viewportHeight: 844,
    }),
    'scrolled',
  );
  assert.equal(s3.scrolled.length, 1);
  assert.equal(s3.focused, 0, 'Recheck must NOT re-focus an already focused target');

  // Already visible -> no scroll
  assert.equal(
    recheckInitialSourceVisibility('#source-S3', {
      currentHash: '#source-S3',
      getElementById: (id) => (id === 'source-S3' ? s3 : null),
      activeElement: s3,
      viewportHeight: 844,
    }),
    'visible',
  );
  assert.equal(s3.scrolled.length, 1);

  // Focus left target -> skipped, no scroll or focus
  const s3Reload = makeTarget('source-S3', -232, -112);
  assert.equal(
    recheckInitialSourceVisibility('#source-S3', {
      currentHash: '#source-S3',
      getElementById: (id) => (id === 'source-S3' ? s3Reload : null),
      activeElement: { id: 'other-link' },
      viewportHeight: 844,
    }),
    'skipped',
  );
  assert.equal(s3Reload.scrolled.length, 0);
  assert.equal(s3Reload.focused, 0);

  // Hash changed or unrelated hash -> skipped
  assert.equal(
    recheckInitialSourceVisibility('#source-S3', {
      currentHash: '#source-S1',
      getElementById: (id) => (id === 'source-S3' ? s3Reload : null),
      activeElement: s3Reload,
      viewportHeight: 844,
    }),
    'skipped',
  );
  assert.equal(
    recheckInitialSourceVisibility('#report-section-executive-summary', {
      currentHash: '#report-section-executive-summary',
      getElementById: () => s3Reload,
      activeElement: s3Reload,
      viewportHeight: 844,
    }),
    'skipped',
  );
  assert.equal(s3Reload.scrolled.length, 0);

  // Scheduler lifecycle tests with controlled events, RAF, and timers
  t.mock.timers.enable({ apis: ['setTimeout'] });

  const makeHarness = (initialTop: number) => {
    const target = makeTarget('source-S3', initialTop, initialTop + 120);
    let currentHash = '#source-S3';
    let activeElement: { id?: string } | null = target;
    let resolveFonts!: () => void;
    const fontsReady = new Promise<void>((resolve) => {
      resolveFonts = resolve;
    });

    const listeners = new Map<string, Set<EventListener>>();
    const addListener = (type: string, fn: EventListener) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(fn);
    };
    const removeListener = (type: string, fn: EventListener) => {
      listeners.get(type)?.delete(fn);
    };
    const emit = (type: string, event: Partial<Event> = {}) => {
      for (const fn of Array.from(listeners.get(type) ?? [])) {
        fn(event as Event);
      }
    };

    let nextRafId = 1;
    const rafQueue = new Map<number, () => void>();
    const requestFrame = (cb: () => void) => {
      const id = nextRafId++;
      rafQueue.set(id, cb);
      return id;
    };
    const cancelFrame = (id: number) => {
      rafQueue.delete(id);
    };
    const flushFrames = () => {
      const pending = Array.from(rafQueue.entries());
      rafQueue.clear();
      for (const [, cb] of pending) cb();
    };

    const stop = scheduleInitialSourceRecheck('#source-S3', {
      getHash: () => currentHash,
      getElementById: (id) => (id === 'source-S3' ? target : null),
      getActiveElement: () => activeElement,
      getViewportHeight: () => 844,
      readyState: 'interactive',
      fontsReady,
      addWindowListener: addListener,
      removeWindowListener: removeListener,
      addDocumentListener: addListener,
      removeDocumentListener: removeListener,
      requestFrame,
      cancelFrame,
      setTimer: (cb, ms) => setTimeout(cb, ms),
      clearTimer: (id) => clearTimeout(id),
    });

    return {
      target,
      listeners,
      rafQueue,
      setHash: (h: string) => { currentHash = h; },
      setActive: (el: { id?: string } | null) => { activeElement = el; },
      resolveFonts,
      emit,
      flushFrames,
      stop,
    };
  };

  // 1. Recovers after fonts.ready -> RAF, pageshow -> RAF, and bounded fallback without refocusing, then auto-cleans up
  const h1 = makeHarness(24);
  // Simulate late font swap clipping target at -104px
  h1.target.top = -104;
  h1.target.bottom = 16;
  h1.resolveFonts();
  await Promise.resolve();
  h1.flushFrames();
  assert.equal(h1.target.scrolled.length, 1);
  assert.equal(h1.target.top, 24);
  assert.equal(h1.target.focused, 0);

  // Simulate late reload scroll restoration pushing target to -232px before pageshow
  h1.target.top = -232;
  h1.target.bottom = -112;
  h1.emit('pageshow');
  h1.flushFrames();
  assert.equal(h1.target.scrolled.length, 2);
  assert.equal(h1.target.top, 24);
  assert.equal(h1.target.focused, 0);

  // Simulate late restoration before final bounded fallback timer (350ms)
  h1.target.top = -104;
  h1.target.bottom = 16;
  t.mock.timers.tick(350);
  h1.flushFrames();
  assert.equal(h1.target.scrolled.length, 3);
  assert.equal(h1.target.focused, 0);
  // After final bounded fallback completes, all listeners are removed (no perpetual monitor)
  const remainingListeners = Array.from(h1.listeners.values()).reduce((sum, set) => sum + set.size, 0);
  assert.equal(remainingListeners, 0, 'Expected all listeners to clean up after bounded settlement window');

  // 2. Stops permanently on each user interaction, focusout, hashchange, and unmount
  for (const stopEvent of ['keydown', 'wheel', 'touchstart', 'pointerdown', 'focusout', 'hashchange'] as const) {
    const h = makeHarness(-104);
    h.emit(stopEvent);
    h.resolveFonts();
    await Promise.resolve();
    h.emit('load');
    h.emit('pageshow');
    t.mock.timers.tick(500);
    h.flushFrames();
    assert.equal(h.target.scrolled.length, 0, `Expected ${stopEvent} to cancel all subsequent visibility rechecks`);
    const left = Array.from(h.listeners.values()).reduce((sum, set) => sum + set.size, 0);
    assert.equal(left, 0, `Expected ${stopEvent} to detach all listeners`);
  }

  // 3. Unmount cleanup cancels all pending RAFs, timers, and listeners
  const hUnmount = makeHarness(-232);
  hUnmount.emit('load');
  hUnmount.stop();
  hUnmount.resolveFonts();
  await Promise.resolve();
  t.mock.timers.tick(500);
  hUnmount.flushFrames();
  assert.equal(hUnmount.target.scrolled.length, 0);
  assert.equal(hUnmount.rafQueue.size, 0);
});

test('reports shortcut helper scopes Cmd/Ctrl+K and Escape cleanly, guards defaultPrevented, editing, and IME', async () => {
  const { isReportSearchShortcut, isReportEscapeDismiss, isEditableElement } = await import('../src/lib/keyboard-shortcuts');

  const inputEl = { tagName: 'INPUT', isContentEditable: false };
  const textareaEl = { tagName: 'TEXTAREA', isContentEditable: false };
  const selectEl = { tagName: 'SELECT', isContentEditable: false };
  const editableDiv = { tagName: 'DIV', isContentEditable: true };
  const bodyEl = { tagName: 'BODY', isContentEditable: false };

  assert.equal(isEditableElement(inputEl), true);
  assert.equal(isEditableElement(textareaEl), true);
  assert.equal(isEditableElement(selectEl), true);
  assert.equal(isEditableElement(editableDiv), true);
  assert.equal(isEditableElement(bodyEl), false);

  // Cmd+K and Ctrl+K outside editable fields work.
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: bodyEl }), true);
  assert.equal(isReportSearchShortcut({ key: 'K', metaKey: false, ctrlKey: true, altKey: false, shiftKey: false, isComposing: false, target: bodyEl }), true);

  // Bare single-letter shortcuts and defaultPrevented events are rejected.
  assert.equal(isReportSearchShortcut({ key: '/', metaKey: false, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: bodyEl }), false);
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: false, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: bodyEl }), false);
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, defaultPrevented: true, target: bodyEl }), false);

  // IME composition and editable controls are guarded.
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: true, target: bodyEl }), false);
  assert.equal(isReportSearchShortcut({ key: 'k', keyCode: 229, metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: bodyEl }), false);
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: inputEl }), false);
  assert.equal(isReportSearchShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false, isComposing: false, target: editableDiv }), false);

  // Escape dismiss respects defaultPrevented, IME composition, and editable controls.
  assert.equal(isReportEscapeDismiss({ key: 'Escape', isComposing: false, defaultPrevented: false, target: bodyEl }), true);
  assert.equal(isReportEscapeDismiss({ key: 'Escape', isComposing: true, defaultPrevented: false, target: bodyEl }), false);
  assert.equal(isReportEscapeDismiss({ key: 'Escape', keyCode: 229, isComposing: false, defaultPrevented: false, target: bodyEl }), false);
  assert.equal(isReportEscapeDismiss({ key: 'Escape', isComposing: false, defaultPrevented: true, target: bodyEl }), false);
  assert.equal(isReportEscapeDismiss({ key: 'Escape', isComposing: false, defaultPrevented: false, target: selectEl }), false);
  assert.equal(isReportEscapeDismiss({ key: 'Escape', isComposing: false, defaultPrevented: false, target: inputEl }), false);
});

test('reports queue uses Filter reports label, compact header, scoped search X hiding, and accurate narrowed/clear/error states', async () => {
  assert.match(reportsSource, /isReportSearchShortcut/);
  assert.match(reportsSource, /isReportEscapeDismiss/);
  assert.match(reportsSource, /aria-label="Clear search"/);
  assert.match(reportsSource, /aria-keyshortcuts="Control\+K Meta\+K"/);
  assert.match(reportsSource, /\[&::-webkit-search-cancel-button\]:hidden/);
  assert.match(reportsSource, /border-\[var\(--field-border\)\]/);
  assert.match(reportsSource, /placeholder:text-\[var\(--field-placeholder\)\]/);
  assert.match(reportsSource, /font-display/);
  assert.match(reportsSource, /refetch:\s*refetchReports/);
  assert.match(reportsSource, /Try again/);
  assert.doesNotMatch(reportsSource, /Tune queue/);
  assert.doesNotMatch(reportsSource, /Search saved threat profiles/);
  assert.doesNotMatch(reportsSource, /generate a new report if the issue persists/i);

  const renderQueue = async ({
    queryString,
    reports = [SAMPLE_REPORT],
    total = reports.length,
    libraryTotal = 2,
    libraryState = 'populated',
    failed = false,
  }: {
    queryString: string;
    reports?: typeof SAMPLE_REPORT[];
    total?: number;
    libraryTotal?: number;
    libraryState?: 'populated' | 'empty' | 'pending' | 'error';
    failed?: boolean;
  }) => {
    const client = new QueryClient({
      defaultOptions: {
        queries: {
          staleTime: Infinity,
          retry: false,
          retryOnMount: false,
          refetchOnMount: false,
        },
      },
    });
    const params = new URLSearchParams(queryString);
    const filters = reportQueryFromSearchParams(params);
    const queryKey = ['reports', 'list', 1, filters];
    if (failed) {
      await client
        .fetchQuery({
          queryKey,
          queryFn: () => Promise.reject(new Error('500')),
        })
        .catch(() => undefined);
    } else {
      client.setQueryData(queryKey, {
        reports,
        pagination: { page: 1, limit: 20, total, pages: total > 0 ? 1 : 0, excluded_on_page: 0 },
      });
    }
    if (libraryState === 'populated') {
      client.setQueryData(['reports', 'library-count'], { reports: [], pagination: { total: libraryTotal } });
    } else if (libraryState === 'empty') {
      client.setQueryData(['reports', 'library-count'], { reports: [], pagination: { total: 0 } });
    } else if (libraryState === 'error') {
      await client
        .fetchQuery({
          queryKey: ['reports', 'library-count'],
          queryFn: () => Promise.reject(new Error('500')),
        })
        .catch(() => undefined);
    }
    client.setQueryData(['search', 'filters'], { threat_types: ['post_exploitation_framework'], categories: ['malware'], tags: [] });

    const workspace = ReportsPage().props.children;
    try {
      return renderToStaticMarkup(
        <AppRouterContext.Provider value={{ back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {}, bfcacheId: 'test' }}>
          <PathnameContext.Provider value="/reports">
            <SearchParamsContext.Provider value={params}>
              <QueryClientProvider client={client}>{workspace}</QueryClientProvider>
            </SearchParamsContext.Provider>
          </PathnameContext.Provider>
        </AppRouterContext.Provider>,
      );
    } finally {
      client.clear();
    }
  };

  // Populated narrowed search
  const populatedHtml = await renderQueue({ queryString: 'query=cobalt&review_state=all&page=1' });
  assert.match(populatedHtml, /aria-label="Clear search"/);
  assert.match(populatedHtml, /aria-controls="review-queue-filters"/);
  assert.match(populatedHtml, />Filter reports</);
  assert.match(populatedHtml, />Unresolved work</);
  assert.match(populatedHtml, />All history</);
  assert.match(populatedHtml, /aria-keyshortcuts="Control\+K Meta\+K"/);
  assert.match(populatedHtml, /data-contract="Card\.ReportReviewRecord\.v1"/);
  assert.doesNotMatch(populatedHtml, /data-contract="Card\.ReportReviewRecord\.v1"[^>]*rounded-xl border border-zinc-200 bg-white/);

  // Narrowed zero-match search on default actionable queue MUST say No matching reports, NEVER clear queue
  const narrowedNoMatchHtml = await renderQueue({
    queryString: 'query=no-such-family',
    reports: [],
    total: 0,
    libraryTotal: 3,
  });
  assert.match(narrowedNoMatchHtml, /No matching reports/);
  assert.match(narrowedNoMatchHtml, /Clear queue constraints/);
  assert.doesNotMatch(narrowedNoMatchHtml, /The review queue is clear|No reports currently need action|View all history/);

  // Unnarrowed actionable queue with library records genuinely reports clear queue
  const clearQueueHtml = await renderQueue({
    queryString: '',
    reports: [],
    total: 0,
    libraryTotal: 3,
    libraryState: 'populated',
  });
  assert.match(clearQueueHtml, /No reports currently need action/);
  assert.match(clearQueueHtml, /The review queue is clear/);
  assert.match(clearQueueHtml, /View all history/);

  // Pending library count MUST NOT flash "No saved reports yet" or first-report generate prompt
  const pendingLibraryHtml = await renderQueue({
    queryString: '',
    reports: [],
    total: 0,
    libraryState: 'pending',
  });
  assert.match(pendingLibraryHtml, /Checking saved report history/);
  assert.doesNotMatch(pendingLibraryHtml, /No saved reports yet|Generate your first report/);

  // Unavailable/failing library count communicates only no unresolved reports found + View all history
  const errorLibraryHtml = await renderQueue({
    queryString: '',
    reports: [],
    total: 0,
    libraryState: 'error',
  });
  assert.match(errorLibraryHtml, /No unresolved reports found/);
  assert.match(errorLibraryHtml, /View all history/);
  assert.doesNotMatch(errorLibraryHtml, /No saved reports yet|Generate your first report/);

  // Resolved empty library genuinely shows first-report guidance
  const emptyLibraryHtml = await renderQueue({
    queryString: '',
    reports: [],
    total: 0,
    libraryState: 'empty',
  });
  assert.match(emptyLibraryHtml, /No saved reports yet/);
  assert.doesNotMatch(emptyLibraryHtml, /View all history/);

  // Error state renders safe copy + Try again retry button without prompting paid generation
  const errorHtml = await renderQueue({ queryString: '', failed: true });
  assert.match(errorHtml, /role="alert"/);
  assert.match(errorHtml, /The saved report list is unavailable/);
  assert.match(errorHtml, /<button[^>]*>Try again<\/button>/);
  assert.doesNotMatch(errorHtml, /generate a new report/i);
});
