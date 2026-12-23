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
  await page.evaluate((value) => { window.signedOut = value; }, signedOut);
  await page.addStyleTag({ content: css });
  await page.addScriptTag({ content: script });
  return page;
}

declare global {
  interface Window {
    signedOut: boolean;
    reportAttempts: number;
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
