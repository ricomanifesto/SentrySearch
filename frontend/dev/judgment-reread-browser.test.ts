import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { build } from 'esbuild';
import { chromium } from 'playwright-core';
import type { ReportDetail } from '../src/lib/api-contracts';
import { briefingFixture } from './briefing-fixture';

const NARRATIVE = 'The archive contains a timestamped audit log.';
const NOTE = 'Name the retention owner.';

test('a judgment re-reads the open report address and keeps its text offline', async (t) => {
  let report: ReportDetail = {
    ...briefingFixture(),
    markdown_content: `## Findings\n\n${NARRATIVE}`,
    evaluation_status: 'completed',
    evaluation_verdict: 'pass',
    evaluation_attempts: 1,
    review_status: 'reviewable',
    eligible_for_judgment: true,
    analyst_disposition: 'unreviewed',
    current_disposition: null,
    disposition_history: [],
  };
  let offline = false;
  const requests: string[] = [];
  const server = createServer(async (req, res) => {
    const url = req.url ?? '';
    if (!url.startsWith('/api/')) {
      res.setHeader('Content-Type', 'text/html');
      return res.end('<!doctype html><div id="root"></div>');
    }
    requests.push(`${req.method} ${url}`);
    if (offline) return req.socket.destroy();
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type, idempotency-key');
    res.setHeader('Access-Control-Max-Age', '600');
    if (req.method === 'OPTIONS') return res.end();
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'POST') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const { disposition, note } = JSON.parse(body);
      const event = {
        id: 'judgment-1',
        disposition,
        note,
        evaluation_attempt: 1,
        created_at: '2026-07-17T10:00:00Z',
        is_current: true,
      };
      report = {
        ...report,
        analyst_disposition: disposition,
        current_disposition: event,
        disposition_history: [event],
      };
      return res.end(JSON.stringify(event));
    }
    // The API leaves the text out of a reply that did not ask for it.
    const withText = url.endsWith('include_content=true');
    return res.end(JSON.stringify(withText ? report : { ...report, markdown_content: null }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const { port } = server.address() as AddressInfo;

  const { outputFiles } = await build({
    stdin: {
      resolveDir: process.cwd(),
      contents: `
        import './dev/workspace-browser';
        import { api } from './src/lib/api';
        // Use the real report read, with a token so the browser asks permission as it does when signed in.
        delete api.getReport;
        api.getAccessToken = async () => 'reader-token';
        api.setActiveUserId('reader');
      `,
    },
    bundle: true,
    write: false,
    define: {
      'process.env': '{}',
      'process.env.NODE_ENV': '"production"',
      'process.env.NEXT_PUBLIC_API_URL': JSON.stringify(`http://127.0.0.1:${port}`),
    },
  });
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' },
  );
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  async function open() {
    // The page and the API share one server but not one origin.
    await page.goto(`http://localhost:${port}/reports/archive`);
    await page.addScriptTag({ content: outputFiles[0].text });
    await page.getByText(NARRATIVE).first().waitFor();
  }
  async function assertJudged() {
    await page.getByText('Judgment history · 1').waitFor();
    await page.getByText('Judgment history · 1').click();
    const entry = page.getByRole('listitem').filter({ hasText: NOTE });
    assert.match(await entry.innerText(), /Needs revision/);
    assert.match(await entry.innerText(), /current vintage/);
    assert.ok(await page.getByText(NARRATIVE).first().isVisible());
  }

  await open();
  const [openRead] = requests.filter((request) => request.startsWith('GET /api/reports/archive'));
  requests.length = 0;
  await page.getByRole('radio', { name: /Needs revision/ }).check();
  await page.getByRole('textbox', { name: /note/i }).fill(NOTE);
  await page.getByRole('button', { name: 'Record judgment' }).click();
  await assertJudged();
  // One permission request, for the judgment itself. The re-read reuses the one from opening the report.
  assert.deepEqual(requests, [
    'OPTIONS /api/reports/archive/dispositions',
    'POST /api/reports/archive/dispositions',
    openRead,
  ]);

  offline = true;
  await open();
  await assertJudged();
});
