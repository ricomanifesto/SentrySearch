import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { build } from 'esbuild';
import { chromium } from 'playwright-core';
import postcss from 'postcss';
import tailwind from '@tailwindcss/postcss';

test('phone readers can compare, reselect, print and present without using a cached report', async (t) => {
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' },
  );
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 320, height: 740 } });
  page.setDefaultTimeout(60000);
  await page.route('**/*', (route) =>
    route.request().isNavigationRequest()
      ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' })
      : route.abort(),
  );
  const { outputFiles } = await build({
    stdin: {
      resolveDir: process.cwd(),
      contents: `
      import './dev/workspace-browser';
      import { api } from './src/lib/api';
      import { briefingFixture } from './dev/briefing-fixture';
      const reports = ['first', 'second'].map((id,i) => ({
        ...briefingFixture(), id, analyst_disposition: 'accepted', eligible_for_acceptance: true,
        eligible_for_handoff: true, created_at: '2026-07-1' + i + 'T12:00:00Z'
      }));
      api.searchReports = async () => ({ reports, pagination: {page:1,limit:20,pages:1,total:2} });
      api.getReportsBatch = async ids => reports.filter(r => ids.includes(r.id))
        .map(r => ({ ...r, eligible_for_handoff: !location.hash }));
    `,
    },
    bundle: true,
    write: false,
    define: { 'process.env': '{}', 'process.env.NODE_ENV': '"production"' },
  });
  const from = resolve('src/app/globals.css');
  const css = (await postcss([tailwind()]).process(await readFile(from, 'utf8'), { from })).css;
  async function open(path: string) {
    await page.goto('http://workspace.test' + path);
    await page.addStyleTag({ content: css });
    await page.addScriptTag({ content: outputFiles[0].text });
  }
  await open('/reports');
  await page.getByText('Compare reports', { exact: true }).first().click();
  const first = page.getByLabel('First report');
  await first.selectOption('second');
  const second = page.getByLabel('Second report');
  await second.selectOption('first');
  await page.getByRole('button', { name: 'Compare selection' }).press('Enter');
  await page.getByText('What changed').waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await first.selectOption('');
  assert.equal(await page.getByText('What changed').count(), 0);

  await open('/export');
  const slides = page.getByRole('button', { name: 'Download slides' });
  assert.ok(await slides.isDisabled());
  await page
    .getByRole('checkbox', { name: /Archive audit/ })
    .first()
    .check();
  await page.evaluate(() => {
    location.hash = 'revoked';
  });
  await slides.click();
  await page.getByRole('alert').filter({ hasText: 'could not be verified' }).waitFor();
  await page.evaluate(() => {
    location.hash = '';
  });
  const frame = page.waitForEvent('frameattached');
  await page.getByRole('button', { name: 'Print executive PDF' }).press('Enter');
  const print = await frame;
  await print.getByRole('heading', { name: 'Archive audit' }).waitFor({ state: 'attached' });
  const download = page.waitForEvent('download');
  await slides.press('Enter');
  const deck = await download;
  assert.match(deck.suggestedFilename(), /\.html$/);
  const html = await readFile(await deck.path(), 'utf8');
  const presentation = await browser.newPage({ viewport: { width: 320, height: 740 } });
  await presentation.setContent(html);
  assert.equal(await presentation.locator('section:visible').count(), 1);
  assert.equal(await presentation.evaluate(() => document.activeElement?.tagName), 'BODY');
  await presentation.keyboard.press('ArrowRight');
  assert.equal(await presentation.evaluate(() => document.activeElement?.tagName), 'SECTION');
  assert.match(await presentation.locator('section:visible').innerText(), /Confidence/);
  await presentation.keyboard.press('End');
  assert.match(await presentation.locator('section:visible').innerText(), /SHA-256/);
  assert.equal(await presentation.evaluate(() => document.documentElement.scrollWidth), 320);
  await presentation.emulateMedia({ media: 'print' });
  assert.ok((await presentation.locator('section:visible').count()) > 4);
  assert.equal(
    (await presentation.pdf({ preferCSSPageSize: true })).subarray(0, 4).toString(),
    '%PDF',
  );
});
