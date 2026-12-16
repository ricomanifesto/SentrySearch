import assert from 'node:assert/strict';
import test from 'node:test';

import { SentrySearchAPI } from '../../src/lib/api';

for (const mode of ['development', 'production'] as const) {
  test(`API diagnostics protect request data in ${mode}`, async (t) => {
    const env = process.env;
    t.after(() => {
      process.env = env;
    });
    process.env = { ...env, NODE_ENV: mode, NEXT_PUBLIC_SUPABASE_URL: '' };

    const logs: unknown[][] = [];
    for (const level of ['debug', 'log', 'info', 'warn', 'error'] as const) {
      t.mock.method(console, level, (...args: unknown[]) => {
        logs.push(args);
      });
    }

    const failure = Object.assign(new Error('private failure detail'), {
      response: { status: 403, data: 'private response' },
    });
    const api = new SentrySearchAPI({
      adapter: async (config) => {
        if (config.url?.includes('private-id')) throw failure;
        assert.match(config.url ?? '', /query=private-query/);
        return { config, data: { total: 0 }, headers: {}, status: 200, statusText: 'OK' };
      },
    });

    assert.deepEqual(await api.listReports(1, 20, { query: 'private-query' }), { total: 0 });
    await assert.rejects(api.getReport('private-id'), (error) => error === failure);
    failure.response.status = Number.NaN;
    await assert.rejects(api.getReport('private-id'), (error) => error === failure);

    const request = ['API request', { method: 'GET' }];
    assert.deepEqual(
      logs,
      mode === 'development'
        ? [
            request,
            request,
            ['API request failed', { status: 403 }],
            request,
            ['API request failed'],
          ]
        : [],
    );
  });
}
