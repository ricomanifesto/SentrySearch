import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import test, { after, before } from 'node:test';
import { build } from 'esbuild';
import postcss from 'postcss';
import tailwind from '@tailwindcss/postcss';
import { chromium, type Browser, type Page } from 'playwright-core';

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

async function open(path: string) {
  const page = await browser.newPage({ viewport: { width: 320, height: 740 } });
  page.setDefaultTimeout(15000);
  page.on('pageerror', (error) => console.error(error));
  await page.route('**/*', (route) => route.request().isNavigationRequest()
    ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' })
    : route.abort());
  await page.goto('http://workspace.test' + path);
  await page.addStyleTag({ content: css });
  await page.addScriptTag({ content: script });
  return page;
}

declare global {
  interface Window {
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
