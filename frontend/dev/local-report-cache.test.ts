import assert from 'node:assert/strict';
import test from 'node:test';
import { AxiosError, AxiosHeaders, type AxiosAdapter } from 'axios';
import type { User } from '@supabase/supabase-js';

import {
  DEFAULT_REPORT_REPLICA_MAX_AGE_MS,
  DEFAULT_REPORT_REPLICA_MAX_ENTRIES,
  LocalReportCache,
  REPORT_REPLICA_DB_NAME,
  REPORT_REPLICA_STORE_NAME,
  buildReportVintageStamp,
  buildSummaryVintageStamp,
  matchesSummaryVintage,
} from '../src/lib/local-report-cache';
import { ExportHandoffEligibilityError, SentrySearchAPI } from '../src/lib/api';
import { createAppQueryClient } from '../src/lib/providers';
import {
  createAuthSessionLifecycleSync,
  subscribeToAuthSession,
} from '../src/contexts/auth-context';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import type { ExportConfig, Report, ReportDetail } from '../src/lib/api-contracts';

function makeReport(overrides: Partial<ReportDetail> = {}): ReportDetail {
  return {
    ...structuredClone(SAMPLE_REPORT),
    id: 'rep-1',
    status: 'completed',
    evaluation_status: 'completed',
    evaluation_verdict: 'pass',
    evaluation_attempts: 1,
    review_status: 'reviewable',
    analyst_disposition: 'accepted',
    eligible_for_judgment: true,
    eligible_for_acceptance: true,
    eligible_for_handoff: true,
    current_disposition: {
      id: 'disp-1',
      disposition: 'accepted',
      note: 'Verified against primary sources.',
      evaluation_attempt: 1,
      created_at: '2026-12-16T10:00:00.000Z',
      is_current: true,
    },
    ...overrides,
  };
}

function toSummary(detail: ReportDetail): Report {
  const summary: Report = {
    id: detail.id,
    tool_name: detail.tool_name,
    category: detail.category,
    threat_type: detail.threat_type,
    classification_status: detail.classification_status,
    claim_attribution_status: detail.claim_attribution_status,
    claim_attribution_version: detail.claim_attribution_version,
    evidence_admissibility_status: detail.evidence_admissibility_status,
    evidence_admissibility_version: detail.evidence_admissibility_version,
    evaluation_verdict: detail.evaluation_verdict,
    evaluation_schema_version: detail.evaluation_schema_version,
    checks_passed: detail.checks_passed,
    checks_total: detail.checks_total,
    blocking_failures: detail.blocking_failures,
    advisory_failures: detail.advisory_failures,
    quality_score: detail.quality_score,
    created_at: detail.created_at,
    processing_time_ms: detail.processing_time_ms,
    status: detail.status,
    generation_stage: detail.generation_stage,
    evaluation_status: detail.evaluation_status,
    evaluation_attempts: detail.evaluation_attempts,
    evaluated_at: detail.evaluated_at,
    review_status: detail.review_status,
    analyst_disposition: detail.analyst_disposition,
    eligible_for_judgment: detail.eligible_for_judgment,
    eligible_for_acceptance: detail.eligible_for_acceptance,
    eligible_for_handoff: detail.eligible_for_handoff,
    content_preview: detail.content_preview,
  };
  return summary;
}

function createMockReplicaIndexedDB(
  options: { failOpen?: boolean; failTransaction?: boolean } = {},
) {
  const databases = new Map<string, Map<string, Map<string, unknown>>>();

  function makeRequest<T>(executor: () => T): IDBRequest<T> {
    const req: {
      result: T | undefined;
      error: DOMException | null;
      onsuccess: ((ev: Event) => void) | null;
      onerror: ((ev: Event) => void) | null;
    } = {
      result: undefined,
      error: null,
      onsuccess: null,
      onerror: null,
    };

    queueMicrotask(() => {
      try {
        req.result = executor();
        req.onsuccess?.({ target: req } as unknown as Event);
      } catch (err) {
        req.error = err as DOMException;
        req.onerror?.({ target: req } as unknown as Event);
      }
    });

    return req as unknown as IDBRequest<T>;
  }

  const factory = {
    open(name: string) {
      const openReq: {
        result: unknown;
        error: DOMException | null;
        onupgradeneeded: ((ev: IDBVersionChangeEvent) => void) | null;
        onsuccess: ((ev: Event) => void) | null;
        onerror: ((ev: Event) => void) | null;
      } = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };

      queueMicrotask(() => {
        if (options.failOpen) {
          openReq.error = new DOMException('IndexedDB blocked', 'SecurityError');
          openReq.onerror?.({ target: openReq } as unknown as Event);
          return;
        }

        const isNew = !databases.has(name);
        if (isNew) {
          databases.set(name, new Map());
        }
        const stores = databases.get(name)!;

        const db = {
          objectStoreNames: {
            contains: (storeName: string) => stores.has(storeName),
          },
          createObjectStore: (storeName: string) => {
            if (!stores.has(storeName)) {
              stores.set(storeName, new Map());
            }
            return {};
          },
          transaction: (storeName: string) => {
            if (options.failTransaction) {
              throw new DOMException('Transaction unavailable', 'InvalidStateError');
            }
            const storeMap = stores.get(storeName);
            if (!storeMap) {
              throw new DOMException(`Missing store ${storeName}`, 'NotFoundError');
            }
            let pendingOps = 0;
            let completeScheduled = false;
            const tx: {
              oncomplete: ((ev: Event) => void) | null;
              onerror: ((ev: Event) => void) | null;
              onabort: ((ev: Event) => void) | null;
              error: DOMException | null;
              objectStore: (requested: string) => unknown;
            } = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              error: null,
              objectStore: (requested: string) => {
                const target = stores.get(requested)!;
                const scheduleComplete = () => {
                  if (pendingOps === 0 && !completeScheduled) {
                    completeScheduled = true;
                    queueMicrotask(() => tx.oncomplete?.({ target: tx } as unknown as Event));
                  }
                };
                const track = <T>(fn: () => T) => {
                  pendingOps += 1;
                  return makeRequest(() => {
                    try {
                      return fn();
                    } finally {
                      pendingOps -= 1;
                      scheduleComplete();
                    }
                  });
                };
                return {
                  get: (key: string) =>
                    track(() => {
                      const found = target.get(key);
                      return found === undefined ? undefined : structuredClone(found);
                    }),
                  getAll: () =>
                    track(() =>
                      Array.from(target.values()).map((entry) => structuredClone(entry)),
                    ),
                  put: (value: { key: string }) =>
                    track(() => {
                      target.set(value.key, structuredClone(value));
                      return value.key;
                    }),
                  delete: (key: string) =>
                    track(() => {
                      target.delete(key);
                      return undefined;
                    }),
                  clear: () =>
                    track(() => {
                      target.clear();
                      return undefined;
                    }),
                };
              },
            };
            return tx;
          },
          close: () => undefined,
        };

        openReq.result = db;
        if (isNew) {
          openReq.onupgradeneeded?.({ target: openReq } as unknown as IDBVersionChangeEvent);
        }
        openReq.onsuccess?.({ target: openReq } as unknown as Event);
      });

      return openReq as unknown as IDBOpenDBRequest;
    },
  };

  return {
    factory: factory as unknown as IDBFactory,
    getRawStore(dbName: string, storeName: string) {
      return databases.get(dbName)?.get(storeName);
    },
  };
}

function makeHttpError(status: number, detail = 'Request failed'): AxiosError {
  const error = new AxiosError(detail);
  error.response = {
    status,
    statusText: 'Error',
    data: { detail },
    headers: {},
    config: { headers: new AxiosHeaders() },
  };
  return error;
}

const baseExportConfig: ExportConfig = {
  format: 'json',
  include_content: true,
  include_metadata: true,
  include_sources: true,
  include_tags: false,
};

test('enforces strict user isolation, non-empty userId guards, and defensive cloning', async () => {
  const idb = createMockReplicaIndexedDB();
  const cache = new LocalReportCache({ idbFactory: idb.factory });
  const report = makeReport({ id: 'rep-iso', tool_name: 'Sliver C2' });

  // Writes without a valid userId are no-ops
  assert.equal(await cache.put(null, report, true), false);
  assert.equal(await cache.put('', report, true), false);
  assert.equal(await cache.put('   ', report, true), false);
  assert.equal(idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME), undefined);

  // Store for user-a
  assert.equal(await cache.put('user-a', report, true), true);
  const rawStore = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME);
  assert.ok(rawStore?.has('user-a:rep-iso'));

  // Visible to user-a, invisible to user-b and null/empty
  const hitA = await cache.get('user-a', 'rep-iso', { includeContent: true });
  assert.equal(hitA?.tool_name, 'Sliver C2');
  assert.equal(await cache.get('user-b', 'rep-iso', { includeContent: true }), null);
  assert.equal(await cache.get(null, 'rep-iso', { includeContent: true }), null);
  assert.equal(await cache.get('', 'rep-iso', { includeContent: true }), null);

  // Defensive clone prevents external mutation from corrupting cached entry
  if (hitA) {
    hitA.tool_name = 'Tampered';
  }
  const rereadA = await cache.get('user-a', 'rep-iso', { includeContent: true });
  assert.equal(rereadA?.tool_name, 'Sliver C2');
});

test('caches only completed reports and enforces includeContent matching', async () => {
  const cache = new LocalReportCache({ idbFactory: null });

  assert.equal(await cache.put('user-a', makeReport({ id: 'gen', status: 'generating' }), true), false);
  assert.equal(await cache.put('user-a', makeReport({ id: 'fail', status: 'failed' }), true), false);
  assert.equal(await cache.get('user-a', 'gen', { includeContent: false }), null);
  assert.equal(await cache.get('user-a', 'fail', { includeContent: false }), null);

  // Metadata-only entry cannot satisfy includeContent: true
  const metadataOnly = makeReport({ id: 'meta-1', markdown_content: undefined });
  assert.equal(await cache.put('user-a', metadataOnly, false), true);
  assert.equal(await cache.get('user-a', 'meta-1', { includeContent: true }), null);
  const metaHit = await cache.get('user-a', 'meta-1', { includeContent: false });
  assert.equal(metaHit?.id, 'meta-1');

  // Full-content entry satisfies both includeContent: true and false
  const fullReport = makeReport({ id: 'meta-1', markdown_content: '# Full narrative' });
  assert.equal(await cache.put('user-a', fullReport, true), true);
  assert.equal(
    (await cache.get('user-a', 'meta-1', { includeContent: true }))?.markdown_content,
    '# Full narrative',
  );
  assert.equal(
    (await cache.get('user-a', 'meta-1', { includeContent: false }))?.id,
    'meta-1',
  );
});

test('persists to IndexedDB across instances and falls back gracefully when IndexedDB fails', async () => {
  const idb = createMockReplicaIndexedDB();
  const writer = new LocalReportCache({ idbFactory: idb.factory });
  const report = makeReport({ id: 'rep-persist', tool_name: 'Cobalt Strike' });
  await writer.put('user-a', report, true);

  // Fresh instance with empty in-memory map reads from IndexedDB
  const reader = new LocalReportCache({ idbFactory: idb.factory });
  const hydrated = await reader.get('user-a', 'rep-persist', { includeContent: true });
  assert.equal(hydrated?.tool_name, 'Cobalt Strike');
  assert.equal(await reader.get('user-b', 'rep-persist', { includeContent: true }), null);

  // Blocked open falls back cleanly to in-memory storage
  const blockedOpen = createMockReplicaIndexedDB({ failOpen: true });
  const fallbackA = new LocalReportCache({ idbFactory: blockedOpen.factory });
  await fallbackA.put('user-a', report, true);
  assert.equal((await fallbackA.get('user-a', 'rep-persist', { includeContent: true }))?.id, 'rep-persist');

  // Failed transaction falls back cleanly to in-memory storage
  const blockedTx = createMockReplicaIndexedDB({ failTransaction: true });
  const fallbackB = new LocalReportCache({ idbFactory: blockedTx.factory });
  await fallbackB.put('user-a', report, true);
  assert.equal((await fallbackB.get('user-a', 'rep-persist', { includeContent: true }))?.id, 'rep-persist');
});

test('enforces 24h default TTL expiry and 200-entry bounded retention evicting oldest cachedAt', async () => {
  assert.equal(DEFAULT_REPORT_REPLICA_MAX_AGE_MS, 24 * 60 * 60 * 1000);
  assert.equal(DEFAULT_REPORT_REPLICA_MAX_ENTRIES, 200);

  const idb = createMockReplicaIndexedDB();
  let now = 1_000_000;
  const cache = new LocalReportCache({
    idbFactory: idb.factory,
    maxAgeMs: 60_000,
    maxEntries: 3,
    now: () => now,
  });

  await cache.put('user-a', makeReport({ id: 'r1' }), true);
  now += 1_000;
  await cache.put('user-a', makeReport({ id: 'r2' }), true);
  now += 1_000;
  await cache.put('user-a', makeReport({ id: 'r3' }), true);
  now += 1_000;
  // Exceeds cap of 3 -> evicts r1 (oldest cachedAt)
  await cache.put('user-a', makeReport({ id: 'r4' }), true);

  assert.equal(await cache.get('user-a', 'r1', { includeContent: true }), null);
  assert.equal((await cache.get('user-a', 'r2', { includeContent: true }))?.id, 'r2');
  assert.equal((await cache.get('user-a', 'r3', { includeContent: true }))?.id, 'r3');
  assert.equal((await cache.get('user-a', 'r4', { includeContent: true }))?.id, 'r4');

  const rawStore = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME);
  assert.equal(rawStore?.size, 3);
  assert.equal(rawStore?.has('user-a:r1'), false);

  // Fresh instance writing r5 also respects the cap in IndexedDB and evicts r2
  now += 1_000;
  const freshCache = new LocalReportCache({
    idbFactory: idb.factory,
    maxAgeMs: 60_000,
    maxEntries: 3,
    now: () => now,
  });
  await freshCache.put('user-a', makeReport({ id: 'r5' }), true);
  assert.equal(rawStore?.size, 3);
  assert.equal(rawStore?.has('user-a:r2'), false);
  assert.equal(rawStore?.has('user-a:r5'), true);

  // Advance clock past TTL -> remaining entries expire
  now += 60_001;
  assert.equal(await freshCache.get('user-a', 'r5', { includeContent: true }), null);
  assert.equal(rawStore?.has('user-a:r5'), false);
});

test('computes deterministic vintage stamps and reconciles or clears entries accurately', async () => {
  const idb = createMockReplicaIndexedDB();
  const cache = new LocalReportCache({ idbFactory: idb.factory });

  const base = makeReport({ id: 'r-vintage' });
  const baseStamp = buildReportVintageStamp(base);
  assert.equal(baseStamp, buildReportVintageStamp(makeReport({ id: 'r-vintage' })));

  // Any vintage field change alters the stamp
  assert.notEqual(baseStamp, buildReportVintageStamp(makeReport({ id: 'r-vintage', evaluation_attempts: 2 })));
  assert.notEqual(baseStamp, buildReportVintageStamp(makeReport({ id: 'r-vintage', analyst_disposition: 'rejected' })));
  assert.notEqual(baseStamp, buildReportVintageStamp(makeReport({ id: 'r-vintage', eligible_for_handoff: false })));
  assert.notEqual(
    baseStamp,
    buildReportVintageStamp(
      makeReport({
        id: 'r-vintage',
        current_disposition: { ...base.current_disposition!, id: 'disp-2' },
      }),
    ),
  );

  // Store 3 entries for user-a and 1 for user-b
  const rSame = makeReport({ id: 'r-same' });
  const rDispChanged = makeReport({ id: 'r-disp', analyst_disposition: 'unreviewed', eligible_for_handoff: false });
  const rAttemptChanged = makeReport({ id: 'r-attempt', evaluation_attempts: 1 });
  const rUntouched = makeReport({ id: 'r-other-page' });
  await cache.putMany('user-a', [rSame, rDispChanged, rAttemptChanged, rUntouched], true);
  await cache.put('user-b', makeReport({ id: 'r-disp' }), true);

  const entrySame = await cache.getEntry('user-a', 'r-same');
  assert.ok(entrySame);
  assert.equal(entrySame.summaryVintage, buildSummaryVintageStamp(toSummary(rSame)));
  assert.equal(matchesSummaryVintage(entrySame, toSummary(rSame)), true);
  assert.equal(
    matchesSummaryVintage(entrySame, toSummary({ ...rSame, eligible_for_handoff: false })),
    false,
  );

  const evictedCount = await cache.reconcileWithSummaries('user-a', [
    toSummary(rSame),
    toSummary({ ...rDispChanged, analyst_disposition: 'accepted', eligible_for_handoff: true }),
    toSummary({ ...rAttemptChanged, evaluation_attempts: 2 }),
  ]);

  assert.equal(evictedCount, 2);
  assert.ok(await cache.get('user-a', 'r-same', { includeContent: true }));
  assert.ok(await cache.get('user-a', 'r-other-page', { includeContent: true }));
  assert.equal(await cache.get('user-a', 'r-disp', { includeContent: true }), null);
  assert.equal(await cache.get('user-a', 'r-attempt', { includeContent: true }), null);
  // user-b entry for same report ID is untouched
  assert.ok(await cache.get('user-b', 'r-disp', { includeContent: true }));

  // clearUser removes only user-a, leaving user-b intact
  await cache.clearUser('user-a');
  assert.equal(await cache.get('user-a', 'r-same', { includeContent: true }), null);
  assert.ok(await cache.get('user-b', 'r-disp', { includeContent: true }));

  // clearAll wipes everything from memory and IndexedDB
  await cache.clearAll();
  assert.equal(await cache.get('user-b', 'r-disp', { includeContent: true }), null);
  assert.equal(idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)?.size, 0);
});

test('SentrySearchAPI populates replica, evicts on mutations/reconciliation, and falls back only on offline transport errors', async () => {
  const idb = createMockReplicaIndexedDB();
  const replica = new LocalReportCache({ idbFactory: idb.factory });

  let mode:
    | 'ok'
    | 'offline'
    | 'canceled'
    | 401
    | 403
    | 404
    | 500 = 'ok';
  const serverReport = makeReport({ id: 'rep-net', tool_name: 'Live Server Copy' });

  const adapter: AxiosAdapter = async (config) => {
    const url = config.url ?? '';
    const method = (config.method ?? 'get').toLowerCase();

    if (method === 'get' && url.startsWith('/api/reports/rep-net')) {
      if (mode === 'offline') {
        throw new AxiosError('Network Error', 'ERR_NETWORK');
      }
      if (mode === 'canceled') {
        throw new AxiosError('Canceled', 'ERR_CANCELED');
      }
      if (typeof mode === 'number') {
        throw makeHttpError(mode, `HTTP ${mode}`);
      }
      return { data: serverReport, status: 200, statusText: 'OK', headers: {}, config };
    }

    if (method === 'get' && url.startsWith('/api/reports?')) {
      return {
        data: {
          reports: [toSummary({ ...serverReport, analyst_disposition: 'rejected', eligible_for_handoff: false })],
          pagination: { page: 1, limit: 20, total: 1, pages: 1 },
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    }

    if (method === 'post' && url.endsWith('/evaluation')) {
      return {
        data: { report_id: 'rep-net', evaluation_status: 'pending', message: 'Queued' },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    }

    if (method === 'post' && url.endsWith('/dispositions')) {
      return {
        data: { report_id: 'rep-net', analyst_disposition: 'accepted' },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    }

    if (method === 'delete' && url.endsWith('/api/reports/rep-net')) {
      return { data: { message: 'Deleted' }, status: 200, statusText: 'OK', headers: {}, config };
    }

    throw new Error(`Unexpected request: ${method} ${url}`);
  };

  const apiClient = new SentrySearchAPI({ adapter, replica });
  apiClient.setActiveUserId('user-a');

  // 1. Live fetch populates replica
  const fetched = await apiClient.getReport('rep-net', true);
  assert.equal(fetched.tool_name, 'Live Server Copy');
  assert.ok(await replica.get('user-a', 'rep-net', { includeContent: true }));

  // 2. Offline transport error falls back to replica for user-a
  mode = 'offline';
  const offlineHit = await apiClient.getReport('rep-net', true);
  assert.equal(offlineHit.tool_name, 'Live Server Copy');

  // 3. Different user or signed-out user NEVER sees user-a's offline cache
  apiClient.setActiveUserId('user-b');
  await assert.rejects(apiClient.getReport('rep-net', true), /Network Error/);
  apiClient.setActiveUserId(null);
  await assert.rejects(apiClient.getReport('rep-net', true), /Network Error/);
  apiClient.setActiveUserId('user-a');

  // 4. Canceled requests never fall back
  mode = 'canceled';
  await assert.rejects(apiClient.getReport('rep-net', true), /Canceled/);

  // 5. HTTP 401 and 500 NEVER fall back
  for (const status of [401, 500] as const) {
    mode = status;
    await assert.rejects(apiClient.getReport('rep-net', true), (err: unknown) => {
      assert.ok(err instanceof AxiosError);
      assert.equal(err.response?.status, status);
      return true;
    });
  }

  // 6. HTTP 403 and 404 NEVER fall back and evict stale replica entry
  for (const status of [403, 404] as const) {
    await replica.put('user-a', serverReport, true);
    mode = status;
    await assert.rejects(apiClient.getReport('rep-net', true), (err: unknown) => {
      assert.ok(err instanceof AxiosError);
      assert.equal(err.response?.status, status);
      return true;
    });
    assert.equal(await replica.get('user-a', 'rep-net', { includeContent: true }), null);
  }

  // 7. listReports reconciles and evicts mismatched summary vintage
  mode = 'ok';
  await apiClient.getReport('rep-net', true);
  assert.ok(await replica.get('user-a', 'rep-net', { includeContent: true }));
  await apiClient.listReports(1, 20);
  assert.equal(await replica.get('user-a', 'rep-net', { includeContent: true }), null);

  // 8. retryReportEvaluation, appendReportDisposition, deleteReport evict cached entry
  await apiClient.getReport('rep-net', true);
  await apiClient.retryReportEvaluation('rep-net');
  assert.equal(await replica.get('user-a', 'rep-net', { includeContent: true }), null);

  await apiClient.getReport('rep-net', true);
  await apiClient.appendReportDisposition('rep-net', 'accepted', 'Confirmed');
  assert.equal(await replica.get('user-a', 'rep-net', { includeContent: true }), null);

  await apiClient.getReport('rep-net', true);
  await apiClient.deleteReport('rep-net');
  assert.equal(await replica.get('user-a', 'rep-net', { includeContent: true }), null);
});

test('exportReports reuses vintage-matched replica entries on matching exports while keeping selected exports server-authoritative', async () => {
  const idb = createMockReplicaIndexedDB();
  const replica = new LocalReportCache({ idbFactory: idb.factory });

  const r1 = makeReport({ id: 'r1', tool_name: 'Alpha', markdown_content: '# Alpha cached' });
  const r2 = makeReport({ id: 'r2', tool_name: 'Bravo', markdown_content: '# Bravo fresh' });
  const r3 = makeReport({ id: 'r3', tool_name: 'Charlie', markdown_content: '# Charlie cached' });
  const r4StaleCached = makeReport({
    id: 'r4',
    tool_name: 'Delta',
    evaluation_attempts: 1,
    markdown_content: '# Delta old',
  });
  const r4FreshServer = makeReport({
    id: 'r4',
    tool_name: 'Delta',
    evaluation_attempts: 2,
    markdown_content: '# Delta v2',
  });
  const r5MetaCached = makeReport({ id: 'r5', tool_name: 'Echo', markdown_content: undefined });
  const r5FreshServer = makeReport({ id: 'r5', tool_name: 'Echo', markdown_content: '# Echo full' });

  await replica.putMany('user-a', [r1, r3, r4StaleCached], true);
  await replica.put('user-a', r5MetaCached, false);

  const serverDetails = new Map<string, ReportDetail>([
    ['r1', r1],
    ['r2', r2],
    ['r3', r3],
    ['r4', r4FreshServer],
    ['r5', r5FreshServer],
  ]);

  const batchCalls: string[][] = [];
  const adapter: AxiosAdapter = async (config) => {
    const url = config.url ?? '';
    if (url.startsWith('/api/search')) {
      return {
        data: {
          reports: [r1, r2, r3, r4FreshServer, r5FreshServer].map(toSummary),
          pagination: { page: 1, limit: 100, total: 5, pages: 1 },
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    }
    if (url === '/api/reports/batch') {
      const payload = JSON.parse(String(config.data)) as { report_ids: string[] };
      batchCalls.push(payload.report_ids);
      return {
        data: {
          reports: payload.report_ids
            .map((id) => serverDetails.get(id))
            .filter((item): item is ReportDetail => item !== undefined),
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    }
    throw new Error(`Unexpected request: ${url}`);
  };

  const apiClient = new SentrySearchAPI({ adapter, replica });
  apiClient.setActiveUserId('user-a');

  // First matching export: r1 and r3 resolved from replica; only r2, r4 (stale), r5 (no content) requested via batch
  const firstExport = JSON.parse(await apiClient.exportReports({ ...baseExportConfig, selected_reports: [] }));
  assert.deepEqual(batchCalls, [['r2', 'r4', 'r5']]);
  assert.deepEqual(
    firstExport.reports.map((report: { id: string }) => report.id),
    ['r1', 'r2', 'r3', 'r4', 'r5'],
  );
  assert.equal(firstExport.reports[3].markdown_content, '# Delta v2');
  assert.equal(firstExport.reports[4].markdown_content, '# Echo full');

  // Second matching export: all 5 are now vintage-matched hits with content -> 0 batch requests!
  batchCalls.length = 0;
  const secondExport = JSON.parse(await apiClient.exportReports({ ...baseExportConfig, selected_reports: [] }));
  assert.deepEqual(batchCalls, []);
  assert.deepEqual(
    secondExport.reports.map((report: { id: string }) => report.id),
    ['r1', 'r2', 'r3', 'r4', 'r5'],
  );

  // Selected export ALWAYS queries getReportsBatch directly so server revocation fails closed
  serverDetails.set('r1', makeReport({ id: 'r1', eligible_for_handoff: false }));
  batchCalls.length = 0;
  await assert.rejects(
    apiClient.exportReports({ ...baseExportConfig, selected_reports: ['r1', 'r2'] }),
    ExportHandoffEligibilityError,
  );
  assert.deepEqual(batchCalls, [['r1', 'r2']]);

  // Matching export also stays fail-closed if a resolved report is ineligible for handoff
  await assert.rejects(
    apiClient.exportReports({
      ...baseExportConfig,
      selected_reports: [],
      max_reports: 1,
    }),
    ExportHandoffEligibilityError,
  );
});

test('auth lifecycle purges LocalReportCache and QueryClient on sign-out and user identity change', async () => {
  const idb = createMockReplicaIndexedDB();
  const replica = new LocalReportCache({ idbFactory: idb.factory });
  const apiClient = new SentrySearchAPI({ replica });
  const queryClient = createAppQueryClient();

  const lifecycle = createAuthSessionLifecycleSync({
    apiClient,
    replica,
    queryClient,
  });

  try {
    // Pre-populate persisted replica for user-a (simulating reload of same user)
    await replica.put('user-a', makeReport({ id: 'rep-a' }), true);
    queryClient.setQueryData(['report', 'rep-a'], makeReport({ id: 'rep-a' }));

    // Initial sign-in as user-a binds activeUserId without wiping user-a's persisted replica
    assert.equal(await lifecycle.handleUserChange('user-a'), false);
    assert.equal(apiClient.getActiveUserId(), 'user-a');
    assert.ok(await replica.get('user-a', 'rep-a', { includeContent: true }));
    assert.ok(queryClient.getQueryData(['report', 'rep-a']));

    // Same-user token refresh keeps caches warm
    assert.equal(await lifecycle.handleUserChange('user-a'), false);
    assert.ok(await replica.get('user-a', 'rep-a', { includeContent: true }));

    // Direct user switch (user-a -> user-b) purges both replica and QueryClient immediately
    assert.equal(await lifecycle.handleUserChange('user-b'), true);
    assert.equal(apiClient.getActiveUserId(), 'user-b');
    assert.equal(await replica.get('user-a', 'rep-a', { includeContent: true }), null);
    assert.equal(queryClient.getQueryData(['report', 'rep-a']), undefined);
    assert.equal(idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)?.size, 0);

    // Populate user-b, then sign out via auth-state change (user-b -> null)
    await replica.put('user-b', makeReport({ id: 'rep-b' }), true);
    queryClient.setQueryData(['report', 'rep-b'], makeReport({ id: 'rep-b' }));
    assert.equal(await lifecycle.handleUserChange(null), true);
    assert.equal(apiClient.getActiveUserId(), null);
    assert.equal(await replica.get('user-b', 'rep-b', { includeContent: true }), null);
    assert.equal(queryClient.getQueryData(['report', 'rep-b']), undefined);

    // Explicit signOut purge works unconditionally even via subscribeToAuthSession
    const authHook: {
      emit?: (event: string, session: { user?: User | null } | null) => void | Promise<void>;
    } = {};
    const { initialSession, unsubscribe } = subscribeToAuthSession(
      {
        auth: {
          getSession: async () => ({
            data: { session: { user: { id: 'user-c' } as User } },
          }),
          onAuthStateChange: (cb) => {
            authHook.emit = cb;
            return { data: { subscription: { unsubscribe: () => undefined } } };
          },
        },
      },
      {
        onUserChange: (nextUser) => {
          void lifecycle.handleUserChange(nextUser?.id ?? null);
        },
        onLoadingChange: () => undefined,
      },
    );

    await initialSession;
    assert.equal(apiClient.getActiveUserId(), 'user-c');
    await replica.put('user-c', makeReport({ id: 'rep-c' }), true);
    queryClient.setQueryData(['report', 'rep-c'], makeReport({ id: 'rep-c' }));

    await lifecycle.purgeSessionCaches();
    assert.equal(apiClient.getActiveUserId(), null);
    assert.equal(await replica.get('user-c', 'rep-c', { includeContent: true }), null);
    assert.equal(queryClient.getQueryData(['report', 'rep-c']), undefined);

    // Subsequent auth event from another tab firing SIGNED_OUT stays clean
    await authHook.emit?.('SIGNED_OUT', null);
    assert.equal(apiClient.getActiveUserId(), null);
    unsubscribe();
  } finally {
    queryClient.clear();
  }
});

test('private report requests cannot cross an account switch or sign-out and return', async () => {
  for (const mode of ['detail', 'batch', 'export', 'return', 'offline']) {
    const idb = createMockReplicaIndexedDB();
    const replica = new LocalReportCache({ idbFactory: idb.factory });
    const started = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const report = makeReport({ tool_name: 'Private to A' });
    let offline = mode === 'offline';
    const apiClient = new SentrySearchAPI({
      replica,
      adapter: async (config) => {
        started.resolve();
        await finish.promise;
        if (offline) throw new AxiosError('Network Error', 'ERR_NETWORK');
        const data = config.method === 'post' ? { reports: [report] } : report;
        return { data, status: 200, statusText: 'OK', headers: {}, config };
      },
    });
    const lifecycle = createAuthSessionLifecycleSync({ apiClient, replica });
    await lifecycle.handleUserChange('a');
    const request = mode === 'export'
      ? apiClient.exportReports({ ...baseExportConfig, selected_reports: [report.id] })
      : mode === 'batch' ? apiClient.getReportsBatch([report.id]) : apiClient.getReport(report.id);
    await started.promise;
    const rejected = assert.rejects(request, /cancel|abort/i, mode);
    if (mode === 'return') await lifecycle.handleUserChange(null);
    const next = mode === 'return' ? 'a' : 'b';
    await lifecycle.handleUserChange(next);
    if (mode === 'offline') await replica.put(next, makeReport({ tool_name: 'Private to B' }), true);
    finish.resolve();
    await rejected;
    offline = true;
    const reopened = new LocalReportCache({ idbFactory: idb.factory });
    if (mode === 'offline') {
      assert.equal((await apiClient.getReport(report.id)).tool_name, 'Private to B');
    } else {
      await assert.rejects(apiClient.getReport(report.id), /Network Error/);
      assert.equal(await reopened.get(next, report.id), null);
      assert.equal(await reopened.get('a', report.id), null);
    }
  }
});

test('restored detail and matching export reject a different nested report identity', async () => {
  const idb = createMockReplicaIndexedDB();
  const replica = new LocalReportCache({ idbFactory: idb.factory });
  const expected = makeReport();
  await replica.put('user', expected, true);
  const records = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  const key = 'user:' + expected.id;
  const entry = records.get(key) as object;
  records.set(key, { ...entry, report: makeReport({ id: 'other' }) });
  const reopened = new LocalReportCache({ idbFactory: idb.factory });
  assert.equal(await reopened.get('user', expected.id), null);
  const summary = toSummary(expected);
  const result = await reopened.resolveMatchingSummaries('user', [summary], { includeContent: true });
  assert.equal(result.hits.size, 0);
  assert.deepEqual(result.misses, [summary]);
});

test('a purge during replica persistence cannot resurrect an old account on reload', async () => {
  const idb = createMockReplicaIndexedDB();
  const replica = new LocalReportCache({ idbFactory: idb.factory });
  const write = replica.put('user', makeReport(), true);
  await replica.clearAll();
  await write;
  assert.equal(await replica.get('user', 'rep-1'), null);
  const reopened = new LocalReportCache({ idbFactory: idb.factory });
  assert.equal(await reopened.get('user', 'rep-1'), null);
});

test('a slow initial session or purge cannot overwrite a newer account', async () => {
  const initial = Promise.withResolvers<{ data: { session: { user: User } } }>();
  const purge = Promise.withResolvers<void>();
  const apiClient = new SentrySearchAPI();
  const lifecycle = createAuthSessionLifecycleSync({
    apiClient, replica: new LocalReportCache({ idbFactory: null }), onPurge: () => purge.promise,
  });
  const subscription = subscribeToAuthSession({
    auth: {
      getSession: () => initial.promise,
      onAuthStateChange(emit) {
        void emit('SIGNED_IN', { user: { id: 'b' } as User });
        return { data: { subscription: { unsubscribe() {} } } };
      },
    },
  }, {
    onUserChange(user) { void lifecycle.handleUserChange(user?.id ?? null); },
    onLoadingChange() {},
  });
  initial.resolve({ data: { session: { user: { id: 'a' } as User } } });
  await subscription.initialSession;
  assert.equal(apiClient.getActiveUserId(), 'b');
  const switching = lifecycle.handleUserChange('c');
  assert.equal(apiClient.getActiveUserId(), 'c');
  const signingOut = lifecycle.handleUserChange(null);
  assert.equal(apiClient.getActiveUserId(), null);
  purge.resolve();
  await Promise.all([switching, signingOut]);
  assert.equal(apiClient.getActiveUserId(), null);
  subscription.unsubscribe();
});
