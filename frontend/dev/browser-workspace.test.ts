// Test files start in name order. This is the slowest one, so its name puts it near the start.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import postcss from 'postcss';
import tailwind from '@tailwindcss/postcss';
import { chromium, type Browser, type Page } from 'playwright-core';
import { getSafeNextPath } from '../src/lib/auth-next';

let browser: Browser;
let script: string;
let css: string;

before(async () => {
  const bundle = await build({
    entryPoints: ['dev/workspace-browser.tsx'],
    bundle: true,
    write: false,
    define: { 'process.env': '{}', 'process.env.NODE_ENV': '"production"' },
  });
  script = bundle.outputFiles[0].text;
  const from = resolve('src/app/globals.css');
  css = (await postcss([tailwind()]).process(await readFile(from, 'utf8'), { from })).css;
  browser = await chromium.launch(process.env.CHROME_PATH
    ? { executablePath: process.env.CHROME_PATH }
    : { channel: 'chrome' });
});

after(async () => browser?.close());

async function open(path: string, signedOut = false) {
  const page = await browser.newPage({ viewport: { width: 320, height: 740 } });
  page.setDefaultTimeout(15000);
  page.on('pageerror', (error) => console.error(error));
  await page.route('**/*', (route) => route.request().isNavigationRequest()
    ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' })
    : route.abort());
  await page.goto('http://workspace.test' + path);
  await page.evaluate((value) => {
    window.signedOut = value;
    // The offline bundle loads global CSS without Next's generated font variables.
    document.documentElement.style.setProperty('--font-inter', 'system-ui');
    document.documentElement.style.setProperty('--font-newsreader', 'Georgia');
  }, signedOut);
  await page.addStyleTag({ content: css });
  await page.addScriptTag({ content: script });
  return page;
}

declare global {
  interface Window {
    signedOut: boolean;
    reportAttempts: number;
    retries: boolean[];
    alertsShown: number;
    pending: Map<string, (failed: boolean) => void>;
  }
}

async function settle(page: Page, name: string, failed = false) {
  await page.waitForFunction((key) => window.pending.has(key), name);
  await page.evaluate(([key, fail]) => window.pending.get(key)!(fail), [name, failed] as const);
}

test('review queue keeps focus and locks pagination until the latest search resolves', async () => {
  const page = await open('/reports?page=2');
  const input = page.getByRole('searchbox');
  const next = page.getByRole('button', { name: 'Next', exact: true });
  const previous = page.getByRole('button', { name: 'Previous', exact: true });
  await page.getByText('Page 2 of 3').waitFor();
  assert.ok(await previous.isEnabled() && await next.isEnabled());
  for (const query of ['First', 'Second']) {
    await input.fill(query);
    await page.waitForFunction((key) => window.pending.has(key), query);
    await page.locator('[aria-busy=true]').getByText('Original report', { exact: true }).waitFor();
    assert.ok(await input.evaluate((el) => el === document.activeElement));
    assert.ok(await page.getByText('Page 2 of 3').isVisible());
    assert.ok(await previous.isDisabled() && await next.isDisabled());
  }
  await settle(page, 'Second');
  await page.getByText('Second report', { exact: true }).waitFor();
  await settle(page, 'First');
  await page.getByText('Page 1 of 3').waitFor();
  assert.ok(await next.isEnabled() && await previous.isDisabled());
  assert.ok(await input.evaluate((el) => el === document.activeElement));
  assert.equal(await input.inputValue(), 'Second');
  assert.equal(await page.getByText('First report', { exact: true }).count(), 0);
  await next.click();
  await page.getByText('Page 2 of 3').waitFor();
  await page.close();
});

test('export blocks handoff for a nonempty previous scope and recovers after failure', async () => {
  const page = await open('/export');
  const filter = page.getByLabel('Review window');
  const prepare = page.getByRole('button', { name: /package/i });
  await page.getByText('Original report', { exact: true }).waitFor();
  assert.ok(await prepare.isEnabled());
  await filter.selectOption('7');
  await page.getByText('Updating…').waitFor();
  assert.ok(await page.getByText('Original report', { exact: true }).isVisible());
  assert.ok(await page.getByRole('button', { name: 'Select visible' }).isDisabled());
  assert.ok(await prepare.isDisabled());
  await settle(page, '7', true);
  await page.getByText('Original report', { exact: true }).waitFor({ state: 'hidden' });
  assert.ok(await prepare.isDisabled());
  await filter.selectOption('30');
  await settle(page, '30');
  await page.getByText('30 report', { exact: true }).waitFor();
  assert.ok(await prepare.isEnabled());
  await page.close();
});

test('export choices are announced with their question and show state without color', async () => {
  const page = await open('/export');
  await page.getByText('Original report', { exact: true }).waitFor();
  const formats = page.getByRole('group', { name: 'Package format', exact: true }).getByRole('radio');
  assert.equal(await formats.count(), 4);
  assert.equal(
    await page.getByRole('group', { name: 'Package contents', exact: true }).getByRole('checkbox').count(),
    4,
  );
  assert.equal(
    await page.getByRole('group', { name: 'Report selection', exact: true }).getByRole('checkbox', { name: /Original report/ }).count(),
    1,
  );
  // The native radio dot carries the choice, so every radio must be drawn at a usable size.
  for (const radio of await formats.all()) {
    const box = await radio.boundingBox();
    assert.ok(box && box.width >= 16 && box.height >= 16, `Radio is not drawn: ${JSON.stringify(box)}`);
    assert.equal(await radio.evaluate((el) => getComputedStyle(el).clipPath), 'none');
  }
  const json = page.getByRole('radio', { name: /^JSON/ });
  const csv = page.getByRole('radio', { name: /^CSV/ });
  // Computed widths can change on focus even when nothing is drawn, so compare only drawn cues.
  const focusCue = () => csv.evaluate((el) => {
    const { outlineStyle, outlineWidth, boxShadow } = getComputedStyle(el);
    return `${outlineStyle === 'none' ? 'none' : outlineStyle + outlineWidth} / ${boxShadow}`;
  });
  const unfocused = await focusCue();
  await json.focus();
  await page.keyboard.press('ArrowDown');
  assert.ok(await csv.isChecked() && !(await json.isChecked()));
  assert.ok(await csv.evaluate((el) => el === document.activeElement));
  assert.notEqual(await focusCue(), unfocused);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.close();
});

test('phone readers can scroll long code to the end without moving the document', async () => {
  const page = await open('/detail');
  const code = page.locator('pre');
  await code.hover();
  assert.ok(await code.evaluate((el) => el.scrollWidth > el.clientWidth));
  assert.equal(await code.evaluate((el) => getComputedStyle(el).overflowX), 'auto');
  await page.mouse.wheel(5000, 0);
  await page.waitForFunction(() => {
    const el = document.querySelector('pre')!;
    return el.scrollLeft + el.clientWidth >= el.scrollWidth - 1;
  });
  assert.match(await code.innerText(), /END\s*$/);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page.getByRole('link', { name: 'Source' }).click({ trial: true });
  await page.close();
});

test('sample briefing links scroll to the three corresponding report headings', async () => {
  const page = await open('/sample', true);
  const header = page.locator('article > header');
  assert.match(await header.innerText(), /vendor[^.]+\. CISA documented/i);
  for (const heading of ['Capabilities and Observed Use', 'Detection Guidance', 'Mitigation Priorities']) {
    const section = page.getByRole('heading', { name: heading, exact: true });
    const id = await section.getAttribute('id');
    const link = header.locator(`a[href="#${id}"]`);
    assert.equal(await link.count(), 1, heading);
    await link.press('Enter');
    await page.waitForURL(`**/sample#${id}`);
    assert.ok(await section.evaluate((el) => {
      const { top } = el.getBoundingClientRect();
      return top >= 0 && top < innerHeight;
    }), heading);
  }
  await page.close();
});

test('sample target survives sign-in and stays editable without submitting', async () => {
  const sample = await open('/sample', true);
  await sample.getByRole('heading', { level: 1 }).waitFor();
  const path = '/generate?target=Cobalt%20Strike';
  const action = sample.getByRole('link', { name: 'Research Cobalt Strike' });
  assert.equal(await action.getAttribute('href'), path);
  assert.match(await sample.locator('[data-surface="sample-report"]').innerText(), /edit the target before generating/i);
  assert.equal(await sample.locator('a[href="/generate"]').count(), 1);
  await sample.close();

  const guest = await open(path, true);
  await guest.waitForURL('**/auth/signin?next=*');
  const next = getSafeNextPath(new URL(guest.url()).searchParams.get('next'));
  assert.equal(next, path);
  await guest.close();

  const workspace = await open(next);
  const target = workspace.getByRole('textbox', { name: 'Target' });
  assert.equal(await target.inputValue(), 'Cobalt Strike');
  await target.fill('Another target');
  assert.equal(await target.inputValue(), 'Another target');
  assert.equal(await workspace.evaluate(() => window.reportAttempts), 0);
  await workspace.close();
});

test('sandbox offers only the visible public target, including for blocked profiles', async () => {
  const page = await open('/sandbox', true);
  const preview = page.locator('article');
  const action = preview.locator('a[href^="/generate?"]');
  for (const subject of ['Sliver C2', 'Brute Ratel C4', 'LockBit 3.0', 'Lumma Stealer', 'Havoc C2', 'Noodle RAT']) {
    await page.getByRole('button', { name: subject }).click();
    assert.equal(await action.count(), 1, subject);
    assert.equal(await action.getAttribute('href'), '/generate?target=' + encodeURIComponent(subject));
  }
  assert.match(await preview.innerText(), /edit it before generating/i);
  const search = page.getByRole('searchbox');
  await search.fill('Sliver');
  assert.equal(await action.getAttribute('href'), '/generate?target=Sliver%20C2');
  await search.fill('missing profile');
  await page.getByText('No sandbox profiles match the active filters.').waitFor();
  assert.equal(await action.count(), 0);
  assert.equal(await page.locator('a[href="/generate"]').count(), 1);
  await page.close();
});

test('saved briefing ties judgments, evidence coverage and capture dates to keyboard-accessible sources', async () => {
  const page = await open('/reports/archive');
  await page.getByRole('heading', { name: 'Archive audit' }).waitFor();
  const briefing = page.getByRole('region', { name: 'Executive briefing' });
  assert.equal(await briefing.count(), 1);
  assert.match(await briefing.innerText(), /Forensic investigation/);
  assert.match(await briefing.innerText(), /Activity and context/);
  const timeline = briefing.getByRole('figure', { name: 'Snapshot timeline' });
  const matrix = briefing.getByRole('table', { name: 'Evidence coverage' });
  assert.match(await timeline.innerText(), /2026-07-02[\s\S]*2026-07-16[\s\S]*Undated/);
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    await page.evaluate((dark) => document.documentElement.classList.toggle('dark', dark), width === 320);
    assert.ok(await briefing.evaluate(el => el.scrollWidth <= el.clientWidth));
    assert.ok(await matrix.isVisible());
    assert.ok(await timeline.isVisible());
    const out = process.env.BRIEFING_PREVIEW_DIR;
    if (out) await briefing.screenshot({ path: out + '/briefing-' + width + '.png' });
  }
  for (const section of [matrix, timeline, briefing]) {
    await section.locator('a[href="#source-S1"]').first().press('Enter');
    // Native fragment focus can precede the hashchange handler that updates the source highlight.
    await page.waitForFunction(() =>
      location.hash === '#source-S1' &&
      document.activeElement?.id === 'source-S1' &&
      document.activeElement.getAttribute('data-active-source') === 'true'
    );
    await page.locator('#source-evidence').getByRole('link', { name: 'Back to briefing' }).press('Enter');
    await page.waitForFunction(() =>
      location.hash === '#briefing' &&
      document.activeElement?.id === 'briefing' &&
      !document.querySelector('[data-active-source="true"]')
    );
  }
  await briefing.locator('summary').filter({hasText:'View excerpts'}).first().press('Enter');
  assert.ok(await briefing.locator('blockquote').first().isVisible());
  assert.equal(await page.evaluate(() => window.reportAttempts), 0);
  await page.close();
});

test('legacy saved briefing explains missing evidence, retains narrative and blocks handoff', async () => {
  const page = await open('/reports/legacy');
  await page.getByRole('heading', {level:1}).waitFor();
  const briefing = page.locator('#briefing');
  assert.equal(await briefing.count(),1);
  assert.match(await briefing.innerText(), /captured claim evidence/);
  assert.equal(await briefing.locator('table, figure, blockquote').count(),0);
  assert.ok(await page.getByRole('button', {name:'Download markdown'}).isDisabled());
  assert.ok(await page.locator('#intelligence-narrative').isVisible());
  await page.close();
});

test('accepted saved briefing checks fresh eligibility before creating slides', async () => {
  const page = await open('/reports/approved');
  await page.getByRole('heading', { name: 'Archive audit' }).waitFor();
  const slides = page.getByRole('button', {name:'Download slides'});
  assert.equal(await slides.count(), 1);
  assert.ok(await page.getByRole('button', {name:'Print executive PDF'}).isEnabled());
  const downloads: string[] = [];
  page.on('download', item => downloads.push(item.suggestedFilename()));
  await slides.click();
  await page.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();
  assert.deepEqual(downloads, []);
  await page.close();
});

test('a source jump keeps focus where the reader moved it, and Back returns to the source', async () => {
  const page = await open('/sample', true);
  const link = page.locator('[data-contract="Report.RenderedNarrative.v1"] a[href="#source-S1"]').first();
  await link.waitFor();
  // The browser focuses the source before the hashchange handler runs. Move on in that gap.
  await link.evaluate((el: HTMLElement) => {
    const source = document.getElementById('source-S1')!;
    source.addEventListener('focusin', () => queueMicrotask(() => {
      Object.assign(window, { movedBeforeHandler: !source.hasAttribute('data-active-source') });
      el.focus();
    }), { once: true });
  });
  await link.press('Enter');
  await page.locator('#source-S1[data-active-source="true"]').waitFor();
  assert.equal(await page.evaluate(() => (window as unknown as { movedBeforeHandler: boolean }).movedBeforeHandler), true);
  assert.ok(await link.evaluate(el => el === document.activeElement), 'focus must stay where the reader moved it');

  // A jump that the browser does not focus still relies on the handler.
  await page.evaluate(() => window.dispatchEvent(new HashChangeEvent('hashchange')));
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'source-S1');

  const sourceIsActive = () => {
    const source = document.activeElement;
    const box = source?.getBoundingClientRect();
    return source?.id === 'source-S1' && source.getAttribute('data-active-source') === 'true' &&
      !!box && box.top >= 0 && box.top < window.innerHeight;
  };
  await page.getByRole('link', { name: 'Back to narrative' }).press('Enter');
  await page.waitForFunction(() => document.activeElement?.id === 'intelligence-narrative' &&
    !document.querySelector('[data-active-source="true"]'));
  await page.goBack();
  await page.waitForFunction(sourceIsActive);
  await page.close();
});

test('readers reach findings in the first screen before supporting sections on phone and desktop', async (t) => {
  for (const path of ['/reports/blocked', '/sample']) {
    const sample = path === '/sample';
    const page = await open(path, sample);
    const narrative = page.locator('[data-contract="Report.RenderedNarrative.v1"]');
    const heading = narrative.getByRole('heading').first();
    assert.equal(await heading.innerText(), sample ? 'Executive Summary' : 'Tool Overview');
    const description = narrative.locator('p').filter({
      hasText: sample ? /^Cobalt Strike is a commercial/ : /^Description: An audit entry records each export\./,
    });
    const offscreen: number[] = [];
    const support = sample
      ? ['dl', '#sample-inspection-heading', '#source-evidence-heading']
      : ['#briefing', '#review-controls', '#source-evidence-heading'];
    for (const [width, height] of [[320, 740], [390, 844], [1280, 740]]) {
      await page.setViewportSize({ width, height });
      const nav = await page.locator('#root > nav').boundingBox();
      const overview = await heading.boundingBox();
      const content = await description.boundingBox();
      assert.ok(nav && overview && content);
      assert.ok(nav.height > 0 && nav.height <= overview.y && overview.y + overview.height <= content.y);
      const lineHeight = await description.evaluate(el => parseFloat(getComputedStyle(el).lineHeight));
      if (content.y + Math.min(content.height, 2 * lineHeight) > height) offscreen.push(width);
      if (!sample) {
        for (const warning of [/Operational Evidence Safety: Blocked/, /Quality Gate: FAIL/]) {
          const box = await narrative.locator('p').filter({ hasText: warning }).boundingBox();
          assert.ok(box && box.y >= nav.height && box.y + box.height <= overview.y);
        }
      }
      const sourceHeading = await page.locator('#source-evidence-heading').boundingBox();
      assert.ok(sourceHeading);
      t.diagnostic(`${path} at ${width}×${height}: nav height=${nav.height}, heading y=${overview.y}, description y=${content.y}, sources y=${sourceHeading.y}`);
      for (const selector of support) {
        assert.ok(await narrative.evaluate((el, { target, desktop }) => {
          const next = document.querySelector(target)!;
          const followsInDom = Boolean(el.compareDocumentPosition(next) & Node.DOCUMENT_POSITION_FOLLOWING);
          if (!followsInDom) return false;
          const narrativeBox = el.getBoundingClientRect();
          const targetBox = next.getBoundingClientRect();
          if (desktop && target === '#source-evidence-heading') {
            return narrativeBox.right <= targetBox.left;
          }
          return narrativeBox.bottom <= targetBox.top;
        }, { target: selector, desktop: width >= 1280 }), `${path} ${width}px ${selector}`);
      }
    }
    assert.deepEqual(offscreen, [], path + ' must show the start of the description on the first screen');
    if (!sample) {
      const status = page.locator('[data-contract="Report.ReviewStatus.v1"]');
      assert.match(await status.innerText(), /Needs analyst review/);
      assert.match(await status.innerText(), /handoff disabled/i);
      assert.ok(await page.getByRole('button', { name: 'Download markdown' }).isDisabled());
      const details = page.locator('details').filter({ hasText: 'Evidence blockers' });
      const last = details.getByText('Review evidence item 30.', { exact: true });
      assert.equal(await last.count(), 1);
      assert.ok(await last.isHidden());
      await details.locator('summary').press('Enter');
      assert.ok(await last.isVisible());

      // Desktop (1280px) exposes the sticky parent-child outline tree beside the narrative.
      const desktopOutline = page.locator('[data-contract="Report.OutlineTree.v1"]');
      assert.ok(await desktopOutline.isVisible());
      assert.ok(await desktopOutline.getByRole('link', { name: 'Review and export' }).isVisible());
      assert.ok(await desktopOutline.getByRole('link', { name: 'Inspect evaluation' }).isVisible());
      await desktopOutline.getByRole('link', { name: 'Findings', exact: true }).press('Enter');
      await page.waitForURL('**#report-section-findings');
      await desktopOutline.getByRole('link', { name: 'Review sources' }).press('Enter');
      await page.waitForURL('**#source-evidence-heading');

      // Narrow viewports (<1280px) expose the collapsible outline above the narrative.
      await page.setViewportSize({ width: 390, height: 844 });
      const outline = page.locator('summary').filter({ hasText: 'Report outline' });
      assert.match(await outline.innerText(), /review, export and sources/);
      await outline.press('Enter');
      const jumps = page.getByRole('navigation', { name: 'Report sections' });
      assert.ok(await jumps.getByRole('link', { name: 'Review and export' }).isVisible());
      assert.ok(await jumps.getByRole('link', { name: 'Inspect evaluation' }).isVisible());
      await page.getByRole('link', { name: 'Findings', exact: true }).press('Enter');
      await page.waitForURL('**#report-section-findings');
      await jumps.getByRole('link', { name: 'Review sources' }).press('Enter');
      await page.waitForURL('**#source-evidence');
      await page.getByRole('link', { name: 'Back to narrative' }).press('Enter');
      await page.waitForFunction(() => document.activeElement?.id === 'intelligence-narrative');
      await page.keyboard.press('Shift+Tab');
      assert.ok(await page.getByRole('navigation', { name: 'Narrative outline' })
        .evaluate(el => el.contains(document.activeElement)));
      await page.setViewportSize({ width: 1280, height: 740 });
    } else {
      const sampleOutline = page.locator('[data-contract="Report.OutlineTree.v1"]');
      assert.ok(await sampleOutline.isVisible());
      assert.ok(await sampleOutline.getByRole('link', { name: 'Executive Summary', exact: true }).isVisible());
    }
    await narrative.locator('a[href="#source-S1"]').first().press('Enter');
    // The hashchange handler focuses the source again, so wait for its mark before moving on.
    await page.waitForFunction(() =>
      document.activeElement?.id === 'source-S1' &&
      document.activeElement.getAttribute('data-active-source') === 'true'
    );
    await page.getByRole('link', { name: 'Back to narrative' }).press('Enter');
    await page.waitForFunction(() => document.activeElement?.id === 'intelligence-narrative');
    await page.close();
  }
});

test('sticky desktop inspection rail stays pinned on scroll, recovers rail-clipped source jumps, and reveals sources from the outline without losing scroll position', async () => {
  const watchHashSettled = (page: Page) =>
    page.evaluate(
      () =>
        new Promise<void>((resolve) => {
          window.addEventListener(
            'hashchange',
            () => window.requestAnimationFrame(() => window.requestAnimationFrame(() => resolve())),
            { once: true },
          );
        }),
    );

  for (const path of ['/reports/long', '/sample']) {
    const isSample = path === '/sample';
    const page = await open(path, isSample);
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.locator('[data-contract="Report.OutlineTree.v1"]').waitFor();

    // Scroll deep into the report and verify the sticky rail stays pinned at top-20 (80px).
    await page.evaluate(() => window.scrollTo(0, 1200));
    await page.waitForFunction(() => window.scrollY >= 800);
    const scrollBefore = await page.evaluate(() => window.scrollY);
    const railTop = await page.locator('aside#source-evidence').evaluate(
      (el) => Math.round(el.getBoundingClientRect().top),
    );
    assert.equal(railTop, 80, `${path}: expected sticky rail pinned at 80px (top-20), got ${railTop}`);

    // Clicking "Review sources" / "Sources" in the desktop outline reveals #source-evidence-heading
    // and #source-S1 inside the sticky rail without yanking window.scrollY back to the top.
    const outline = page.locator('[data-contract="Report.OutlineTree.v1"]');
    await Promise.all([
      watchHashSettled(page),
      outline.getByRole('link', { name: isSample ? 'Sources' : 'Review sources', exact: true }).click(),
    ]);
    await page.waitForFunction(() => {
      const aside = document.getElementById('source-evidence')!;
      const heading = document.getElementById('source-evidence-heading')!;
      const s1 = document.getElementById('source-S1')!;
      const asideRect = aside.getBoundingClientRect();
      const headingRect = heading.getBoundingClientRect();
      const s1Rect = s1.getBoundingClientRect();
      return (
        window.location.hash === '#source-evidence-heading' &&
        document.activeElement?.id === 'source-evidence-heading' &&
        headingRect.top >= asideRect.top - 1 &&
        headingRect.bottom <= asideRect.bottom + 1 &&
        s1Rect.top >= asideRect.top - 1 &&
        s1Rect.bottom <= asideRect.bottom + 1
      );
    });
    const scrollAfterOutline = await page.evaluate(() => window.scrollY);
    assert.ok(
      Math.abs(scrollAfterOutline - scrollBefore) <= 2,
      `${path}: outline Sources jump yanked window.scrollY from ${scrollBefore} to ${scrollAfterOutline}`,
    );

    if (!isSample) {
      // Jump to S12 deep in the rail while scrolled down, then jump to S1, clip S1 behind the
      // sticky rail's top edge (30px < 80px rail top), and re-click [S1] to prove same-hash
      // container-aware recovery scrolls S1 cleanly inside the rail without yanking window.scrollY.
      const s12Link = page.locator('[data-contract="Report.RenderedNarrative.v1"] a[href="#source-S12"]').first();
      await s12Link.scrollIntoViewIfNeeded();
      const scrollBeforeS12 = await page.evaluate(() => window.scrollY);
      assert.ok(scrollBeforeS12 >= 800, `Expected scrolled narrative before [S12] click, got ${scrollBeforeS12}`);
      await Promise.all([watchHashSettled(page), s12Link.click()]);
      await page.waitForFunction(() =>
        document.activeElement?.id === 'source-S12' &&
        document.activeElement.getAttribute('data-active-source') === 'true',
      );
      const scrollAfterS12 = await page.evaluate(() => window.scrollY);
      assert.ok(
        Math.abs(scrollAfterS12 - scrollBeforeS12) <= 2,
        `[S12] jump yanked window.scrollY from ${scrollBeforeS12} to ${scrollAfterS12}`,
      );

      const s1Link = page.locator('[data-contract="Report.RenderedNarrative.v1"] a[href="#source-S1"]').nth(5);
      await s1Link.scrollIntoViewIfNeeded();
      await Promise.all([watchHashSettled(page), s1Link.click()]);
      await page.waitForFunction(() =>
        document.activeElement?.id === 'source-S1' &&
        document.activeElement.getAttribute('data-active-source') === 'true',
      );

      // Scroll the rail downward so #source-S1 sits clipped above the rail's 80px top edge (around y=30).
      await page.evaluate(() => {
        const aside = document.getElementById('source-evidence')!;
        const s1 = document.getElementById('source-S1')!;
        const currentTop = s1.getBoundingClientRect().top;
        aside.scrollTop += currentTop - 30;
      });
      const clippedTop = await page.locator('#source-S1').evaluate((el) => el.getBoundingClientRect().top);
      assert.ok(clippedTop < 80 && clippedTop > 16, `Expected S1 clipped in [16, 80), got ${clippedTop}`);

      const scrollBeforeSameHash = await page.evaluate(() => window.scrollY);
      await s1Link.click();
      await page.waitForFunction(() => {
        const aside = document.getElementById('source-evidence')!;
        const s1 = document.getElementById('source-S1')!;
        const asideRect = aside.getBoundingClientRect();
        const s1Rect = s1.getBoundingClientRect();
        return s1Rect.top >= asideRect.top + 8 && s1Rect.bottom <= asideRect.bottom;
      });
      const scrollAfterSameHash = await page.evaluate(() => window.scrollY);
      assert.ok(
        Math.abs(scrollAfterSameHash - scrollBeforeSameHash) <= 2,
        `Same-hash [S1] recovery yanked window.scrollY from ${scrollBeforeSameHash} to ${scrollAfterSameHash}`,
      );
    } else {
      // Tall-monitor viewport where the sticky rail fits without internal overflow:
      // clicking a citation while pinned preserves window.scrollY without yanking to top-20.
      await page.setViewportSize({ width: 1440, height: 1500 });
      await page.evaluate(() => window.scrollTo(0, 600));
      await page.waitForFunction(() => window.scrollY >= 400);
      const tallScrollBefore = await page.evaluate(() => window.scrollY);
      const s3Link = page.locator('[data-contract="Report.RenderedNarrative.v1"] a[href="#source-S3"]').first();
      await s3Link.scrollIntoViewIfNeeded();
      const tallScrollReady = await page.evaluate(() => window.scrollY);
      await Promise.all([watchHashSettled(page), s3Link.click()]);
      await page.waitForFunction(() =>
        document.activeElement?.id === 'source-S3' &&
        document.activeElement.getAttribute('data-active-source') === 'true',
      );
      const tallScrollAfter = await page.evaluate(() => window.scrollY);
      assert.ok(
        tallScrollBefore >= 400 && Math.abs(tallScrollAfter - tallScrollReady) <= 2,
        `/sample tall viewport: [S3] jump yanked window.scrollY from ${tallScrollReady} to ${tallScrollAfter}`,
      );

      // Unpinned sticky rail at scrollY=0 (both non-overflowing 1440×1500 and overflowing 1280×1000):
      // clicking [S3] on the first jump must reveal #source-S3 fully inside [0, innerHeight].
      for (const viewport of [
        { width: 1440, height: 1500 },
        { width: 1280, height: 1000 },
      ]) {
        const freshSample = await open('/sample', true);
        await freshSample.setViewportSize(viewport);
        await freshSample.locator('[data-contract="Report.OutlineTree.v1"]').waitFor();
        await freshSample.evaluate(() => window.scrollTo(0, 0));
        await freshSample.waitForFunction(() => window.scrollY === 0);
        const firstS3Link = freshSample
          .locator('[data-contract="Report.RenderedNarrative.v1"] a[href="#source-S3"]')
          .first();
        await Promise.all([watchHashSettled(freshSample), firstS3Link.click()]);
        await freshSample.waitForFunction(() =>
          document.activeElement?.id === 'source-S3' &&
          document.activeElement.getAttribute('data-active-source') === 'true',
        );
        const s3Bounds = await freshSample.evaluate(() => {
          const rect = document.getElementById('source-S3')!.getBoundingClientRect();
          return { top: rect.top, bottom: rect.bottom, vh: window.innerHeight };
        });
        assert.ok(
          s3Bounds.top >= 0 && s3Bounds.bottom <= s3Bounds.vh,
          `/sample unpinned ${viewport.width}×${viewport.height}: #source-S3 clipped (${JSON.stringify(s3Bounds)})`,
        );
        await freshSample.close();
      }
    }

    await page.close();
  }
});

test('retry from an outdated tab shows the finished evaluation without an error', async () => {
  const page = await open('/reports/stalled');
  const retry = page.getByRole('button', { name: 'Retry evaluation', exact: true });
  await retry.waitFor();
  await page.evaluate(() => {
    window.alertsShown = 0;
    new MutationObserver(() => {
      window.alertsShown += document.querySelectorAll('[role=alert]').length;
    }).observe(document.body, { childList: true, subtree: true });
  });
  await retry.click();
  await page.getByText('Reviewable', { exact: true }).waitFor();
  assert.equal(await retry.count(), 0);
  // The page says it saw an unfinished evaluation, so the server can refuse a finished one.
  assert.deepEqual(await page.evaluate(() => window.retries), [true]);
  assert.equal(await page.evaluate(() => window.alertsShown), 0);
  await page.close();
});

test('re-running a finished evaluation stays available', async () => {
  const page = await open('/reports/judged');
  await page.getByRole('button', { name: 'Re-run evaluation', exact: true }).click();
  await page.waitForFunction(() => window.retries.length === 1);
  assert.deepEqual(await page.evaluate(() => window.retries), [false]);
  await page.close();
});

test('landing preview stays framed with aligned padding and zero overflow across 320px-1440px in light and dark themes', async () => {
  const page = await open('/', true);
  await page.getByRole('heading', { level: 1, name: 'Threat reports you can actually defend' }).waitFor();

  const introFirstTag = await page.locator('.landing-intro').evaluate((el) => el.firstElementChild?.tagName);
  assert.equal(introFirstTag, 'H1', 'Expected landing hero intro to lead directly with <h1>');

  const aside = page.locator('aside[aria-label="Sample report preview"]');
  await aside.waitFor();

  for (const width of [320, 768, 1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const dark of [false, true]) {
      await page.evaluate((isDark) => document.documentElement.classList.toggle('dark', isDark), dark);
      const metrics = await page.evaluate(() => {
        const preview = document.querySelector('aside[aria-label="Sample report preview"]') as HTMLElement;
        const header = preview.firstElementChild as HTMLElement;
        const firstItem = preview.querySelector('li') as HTMLElement;
        const asideStyle = getComputedStyle(preview);
        const headerStyle = getComputedStyle(header);
        const itemStyle = getComputedStyle(firstItem);
        const bgMatch = asideStyle.backgroundColor.match(/rgba?\(\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\s*\)/);
        const alpha = bgMatch ? (bgMatch[4] === undefined ? 1 : Number(bgMatch[4])) : 0;
        const rect = preview.getBoundingClientRect();
        const headerRect = header.getBoundingClientRect();
        const itemRect = firstItem.getBoundingClientRect();
        return {
          docScrollWidth: document.documentElement.scrollWidth,
          asideScrollWidth: preview.scrollWidth,
          asideClientWidth: preview.clientWidth,
          asideLeft: rect.left,
          asideRight: rect.right,
          borderTopStyle: asideStyle.borderTopStyle,
          borderTopWidth: parseFloat(asideStyle.borderTopWidth),
          borderRadius: parseFloat(asideStyle.borderTopLeftRadius),
          bgAlpha: alpha,
          headerPadLeft: parseFloat(headerStyle.paddingLeft),
          headerPadRight: parseFloat(headerStyle.paddingRight),
          itemPadLeft: parseFloat(itemStyle.paddingLeft),
          itemPadRight: parseFloat(itemStyle.paddingRight),
          headerContentLeft: headerRect.left + parseFloat(headerStyle.borderLeftWidth) + parseFloat(headerStyle.paddingLeft),
          itemContentLeft: itemRect.left + parseFloat(itemStyle.borderLeftWidth) + parseFloat(itemStyle.paddingLeft),
        };
      });

      const label = `${width}px ${dark ? 'dark' : 'light'}`;
      assert.ok(metrics.docScrollWidth <= width, `${label}: document overflow (${metrics.docScrollWidth} > ${width})`);
      assert.ok(metrics.asideScrollWidth <= metrics.asideClientWidth, `${label}: aside overflow`);
      assert.ok(metrics.asideLeft >= 0 && metrics.asideRight <= width + 0.5, `${label}: aside outside viewport`);
      assert.notEqual(metrics.borderTopStyle, 'none', `${label}: expected bordered sheet plate`);
      assert.ok(metrics.borderTopWidth >= 1, `${label}: expected border width >= 1px`);
      assert.ok(metrics.borderRadius >= 8, `${label}: expected rounded-lg (>= 8px), got ${metrics.borderRadius}`);
      assert.ok(metrics.bgAlpha >= 0.85, `${label}: expected translucent sheet background, got alpha=${metrics.bgAlpha}`);
      const minPad = width >= 640 ? 20 : 16;
      assert.ok(metrics.headerPadLeft >= minPad && metrics.headerPadRight >= minPad, `${label}: expected header padding >= ${minPad}px`);
      assert.ok(metrics.itemPadLeft >= minPad && metrics.itemPadRight >= minPad, `${label}: expected item padding >= ${minPad}px`);
      assert.ok(
        Math.abs(metrics.headerContentLeft - metrics.itemContentLeft) <= 0.5,
        `${label}: expected header and finding text edges to align (${metrics.headerContentLeft} vs ${metrics.itemContentLeft})`,
      );
    }
  }
  await page.close();
});
