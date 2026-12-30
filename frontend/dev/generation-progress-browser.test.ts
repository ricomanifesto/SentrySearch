import assert from 'node:assert/strict';
import test from 'node:test';
import { build } from 'esbuild';
import { chromium } from 'playwright-core';

declare global {
  interface Window {
    showProgress: (stage: string, elapsedSeconds: number) => void;
    announcements: string[];
  }
}

test('generation progress announces each new stage once and stays silent while the timer runs', async (t) => {
  const { outputFiles } = await build({
    stdin: {
      resolveDir: process.cwd(),
      loader: 'tsx',
      contents: `
        import React from 'react';
        import { createRoot } from 'react-dom/client';
        import { flushSync } from 'react-dom';
        import { GenerationProgress } from './src/components/report/generation-progress';
        const root = createRoot(document.getElementById('root'));
        window.showProgress = (stage, elapsedSeconds) => flushSync(() => root.render(
          <GenerationProgress toolName="Example Loader" stage={stage} elapsedSeconds={elapsedSeconds} />,
        ));
      `,
    },
    bundle: true,
    write: false,
    jsx: 'automatic',
    define: { 'process.env': '{}', 'process.env.NODE_ENV': '"production"' },
  });
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' },
  );
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setContent('<!doctype html><div id="root"></div>');
  await page.addScriptTag({ content: outputFiles[0].text });

  await page.evaluate(() => {
    window.showProgress('queued', 1);
    window.announcements = [];
    // Watch only the regions present now. One that is replaced would not be announced.
    for (const region of document.querySelectorAll('[role="status"], [role="alert"], [aria-live]')) {
      new MutationObserver(() => window.announcements.push(region.textContent ?? ''))
        .observe(region, { childList: true, characterData: true, subtree: true });
    }
  });
  const show = async (stage: string, elapsedSeconds: number) => {
    await page.evaluate(([name, seconds]) => window.showProgress(name, seconds), [stage, elapsedSeconds] as const);
    return page.evaluate(() => window.announcements.splice(0));
  };

  assert.deepEqual(await show('queued', 2), []);
  await page.getByText('0m 02s elapsed').waitFor();
  assert.deepEqual(await show('researching', 3), ['Researching sources']);
  assert.deepEqual(await show('researching', 4), []);
  assert.deepEqual(await show('synthesizing', 5), ['Synthesizing narrative']);
  assert.ok(await page.getByRole('heading', { name: 'Synthesizing narrative' }).isVisible());
});
