import assert from 'node:assert/strict';
import test from 'node:test';
import { AxiosError, AxiosHeaders, type AxiosAdapter } from 'axios';
import type { User } from '@supabase/supabase-js';

import {
  DEFAULT_REPORT_REPLICA_MAX_AGE_MS,
  DEFAULT_REPORT_REPLICA_MAX_ENTRIES,
  LOCAL_REPORT_CACHE_SCHEMA_VERSION,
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
  options: {
    failOpen?: boolean;
    failTransaction?: boolean;
    shouldFailOpen?: () => boolean;
    shouldFailGet?: () => boolean;
    shouldFailGetAll?: () => boolean;
    shouldFailWriteTx?: () => boolean;
    onOpen?: (openIndex: number) => Promise<void> | void;
    onGetAll?: () => Promise<void> | void;
    afterGetAll?: () => Promise<void> | void;
    onGet?: () => Promise<void> | void;
    onWriteTx?: () => Promise<void> | void;
    afterWriteTx?: () => Promise<void> | void;
  } = {},
) {
  const databases = new Map<string, Map<string, Map<string, unknown>>>();
  let txChain: Promise<void> = Promise.resolve();
  let openCount = 0;

  function makeSyncRequest<T>(): {
    req: {
      result: T | undefined;
      error: DOMException | null;
      onsuccess: ((ev: Event) => void) | null;
      onerror: ((ev: Event) => void) | null;
    };
  } {
    return {
      req: {
        result: undefined,
        error: null,
        onsuccess: null,
        onerror: null,
      },
    };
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

      const currentOpen = ++openCount;
      const runOpen = async () => {
        if (options.onOpen) {
          await options.onOpen(currentOpen);
        }
        if (options.failOpen || options.shouldFailOpen?.()) {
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
          transaction: (storeName: string, mode: IDBTransactionMode = 'readonly') => {
            if (options.failTransaction) {
              throw new DOMException('Transaction unavailable', 'InvalidStateError');
            }
            if (!stores.has(storeName)) {
              throw new DOMException(`Missing store ${storeName}`, 'NotFoundError');
            }
            // W3C IndexedDB store-level lock ordering: readwrite transactions serialize
            // in creation order; readonly transactions wait for prior readwrite commits.
            const queuedOps: Array<() => Promise<void> | void> = [];
            const ready = Promise.withResolvers<void>();
            const done = Promise.withResolvers<void>();
            const prevChain = txChain;
            if (mode === 'readwrite') {
              txChain = done.promise;
            }
            let started = false;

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
                if (!started) {
                  started = true;
                  queueMicrotask(() => ready.resolve());
                  void (async () => {
                    await prevChain;
                    await ready.promise;
                    if (mode === 'readwrite' && options.onWriteTx) {
                      await options.onWriteTx();
                    }
                    if (mode === 'readwrite' && options.shouldFailWriteTx?.()) {
                      done.resolve();
                      tx.error = new DOMException('Transient write failure', 'AbortError');
                      tx.onerror?.({ target: tx } as unknown as Event);
                      return;
                    }
                    for (const op of queuedOps) {
                      await op();
                    }
                    if (mode === 'readwrite' && options.afterWriteTx) {
                      await options.afterWriteTx();
                    }
                    done.resolve();
                    tx.oncomplete?.({ target: tx } as unknown as Event);
                  })();
                }

                return {
                  get: (key: string) => {
                    const { req } = makeSyncRequest<unknown>();
                    queuedOps.push(async () => {
                      if (options.onGet) {
                        await options.onGet();
                      }
                      if (options.shouldFailGet?.()) {
                        req.error = new DOMException('Transient get failure', 'UnknownError');
                        req.onerror?.({ target: req } as unknown as Event);
                        return;
                      }
                      const found = target.get(key);
                      req.result = found === undefined ? undefined : structuredClone(found);
                      req.onsuccess?.({ target: req } as unknown as Event);
                    });
                    return req as unknown as IDBRequest<unknown>;
                  },
                  getAll: () => {
                    const { req } = makeSyncRequest<unknown[]>();
                    queuedOps.push(async () => {
                      if (options.onGetAll) {
                        await options.onGetAll();
                      }
                      if (options.shouldFailGetAll?.()) {
                        req.error = new DOMException('Transient getAll failure', 'UnknownError');
                        req.onerror?.({ target: req } as unknown as Event);
                        return;
                      }
                      const values = Array.from(target.values()).map((entry) =>
                        structuredClone(entry),
                      );
                      if (options.afterGetAll) {
                        await options.afterGetAll();
                      }
                      req.result = values;
                      req.onsuccess?.({ target: req } as unknown as Event);
                    });
                    return req as unknown as IDBRequest<unknown[]>;
                  },
                  put: (value: { key: string }) => {
                    const { req } = makeSyncRequest<string>();
                    queuedOps.push(() => {
                      target.set(value.key, structuredClone(value));
                      req.result = value.key;
                      req.onsuccess?.({ target: req } as unknown as Event);
                    });
                    return req as unknown as IDBRequest<string>;
                  },
                  delete: (key: string) => {
                    const { req } = makeSyncRequest<undefined>();
                    queuedOps.push(() => {
                      target.delete(key);
                      req.result = undefined;
                      req.onsuccess?.({ target: req } as unknown as Event);
                    });
                    return req as unknown as IDBRequest<undefined>;
                  },
                  clear: () => {
                    const { req } = makeSyncRequest<undefined>();
                    queuedOps.push(() => {
                      target.clear();
                      req.result = undefined;
                      req.onsuccess?.({ target: req } as unknown as Event);
                    });
                    return req as unknown as IDBRequest<undefined>;
                  },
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
      };
      queueMicrotask(() => {
        void runOpen();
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
  await apiClient.retryReportEvaluation('rep-net', true);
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

test('per-key and per-user epochs prevent in-flight putMany and getEntry from resurrecting evicted reports', async () => {
  let pauseNextGetAll = true;
  const getAllEntered = Promise.withResolvers<void>();
  const getAllRelease = Promise.withResolvers<void>();
  const idb = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseNextGetAll) {
        pauseNextGetAll = false;
        getAllEntered.resolve();
        await getAllRelease.promise;
      }
    },
  });

  const replica = new LocalReportCache({ idbFactory: idb.factory });
  const stale = makeReport({ id: 'rep-race' });

  const pendingPut = replica.put('userA', stale, true);
  await getAllEntered.promise;
  await replica.evict('userA', stale.id);
  getAllRelease.resolve();
  await pendingPut;

  assert.equal(await replica.get('userA', stale.id), null);
  const reopened = new LocalReportCache({ idbFactory: idb.factory });
  assert.equal(await reopened.get('userA', stale.id), null);

  // Also test clearUser racing an in-flight putMany.
  let pauseForClear = true;
  const clearEntered = Promise.withResolvers<void>();
  const clearRelease = Promise.withResolvers<void>();
  const idb2 = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseForClear) {
        pauseForClear = false;
        clearEntered.resolve();
        await clearRelease.promise;
      }
    },
  });
  const replica2 = new LocalReportCache({ idbFactory: idb2.factory });
  const pendingPut2 = replica2.put('userA', stale, true);
  await clearEntered.promise;
  await replica2.clearUser('userA');
  clearRelease.resolve();
  await pendingPut2;
  assert.equal(await new LocalReportCache({ idbFactory: idb2.factory }).get('userA', stale.id), null);

  // Also test getEntry racing evict.
  let pauseGet = false;
  const getEntered = Promise.withResolvers<void>();
  const getRelease = Promise.withResolvers<void>();
  const idb3 = createMockReplicaIndexedDB({
    onGet: async () => {
      if (pauseGet) {
        pauseGet = false;
        getEntered.resolve();
        await getRelease.promise;
      }
    },
  });
  const seedCache = new LocalReportCache({ idbFactory: idb3.factory });
  await seedCache.put('userA', stale, true);
  const readerCache = new LocalReportCache({ idbFactory: idb3.factory });
  pauseGet = true;
  const pendingRead = readerCache.getEntry('userA', stale.id);
  await getEntered.promise;
  await readerCache.evict('userA', stale.id);
  getRelease.resolve();
  assert.equal(await pendingRead, null);
  assert.equal(await readerCache.get('userA', stale.id), null);
});

test('reconcileWithSummaries cannot wipe a fresh put that lands while its IDB snapshot is in flight', async () => {
  let pauseReconcileSnapshot = false;
  const snapshotCaptured = Promise.withResolvers<void>();
  const snapshotRelease = Promise.withResolvers<void>();
  const idb = createMockReplicaIndexedDB({
    afterGetAll: async () => {
      if (pauseReconcileSnapshot) {
        pauseReconcileSnapshot = false;
        snapshotCaptured.resolve();
        await snapshotRelease.promise;
      }
    },
  });

  const staleV1 = makeReport({
    id: 'rep-reconcile-race',
    analyst_disposition: 'unreviewed',
    current_disposition: null,
    eligible_for_handoff: false,
  });
  const freshV2 = makeReport({
    id: 'rep-reconcile-race',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
  });

  // Seed stale v1 into IndexedDB, then open a cold LocalReportCache (empty memory).
  const seeder = new LocalReportCache({ idbFactory: idb.factory });
  await seeder.put('userA', staleV1, true);

  const replica = new LocalReportCache({ idbFactory: idb.factory });
  pauseReconcileSnapshot = true;
  const pendingReconcile = replica.reconcileWithSummaries('userA', [toSummary(freshV2)]);
  await snapshotCaptured.promise;

  // Concurrent fresh detail write completes while reconcileWithSummaries holds the stale v1 snapshot.
  await replica.put('userA', freshV2, true);

  snapshotRelease.resolve();
  await pendingReconcile;

  const memAfter = await replica.get('userA', freshV2.id);
  assert.equal(memAfter?.analyst_disposition, 'accepted');
  const reopened = new LocalReportCache({ idbFactory: idb.factory });
  const idbAfter = await reopened.get('userA', freshV2.id);
  assert.equal(idbAfter?.analyst_disposition, 'accepted');

  // Also verify deleteKeysFromIdb's synchronous transaction-level fence: if a put lands
  // while evictMany is awaiting IndexedDB open for its delete transaction, the delete skips the key.
  let pauseNextDeleteOpen = false;
  const deleteOpenEntered = Promise.withResolvers<void>();
  const deleteOpenRelease = Promise.withResolvers<void>();
  const idb2 = createMockReplicaIndexedDB({
    onOpen: async () => {
      if (pauseNextDeleteOpen) {
        pauseNextDeleteOpen = false;
        deleteOpenEntered.resolve();
        await deleteOpenRelease.promise;
      }
    },
  });
  const replica2 = new LocalReportCache({ idbFactory: idb2.factory });
  await replica2.put('userA', staleV1, true);
  pauseNextDeleteOpen = true;
  const pendingEvict = replica2.evict('userA', staleV1.id);
  await deleteOpenEntered.promise;
  await replica2.put('userA', freshV2, true);
  deleteOpenRelease.resolve();
  await pendingEvict;

  assert.equal((await replica2.get('userA', freshV2.id))?.analyst_disposition, 'accepted');
  const reopened2 = new LocalReportCache({ idbFactory: idb2.factory });
  assert.equal((await reopened2.get('userA', freshV2.id))?.analyst_disposition, 'accepted');
});

test('reconcileWithSummaries respects authoritative in-memory entry when a concurrent put is paused before IDB write', async () => {
  let pauseFirstGetAll = false;
  const putPaused = Promise.withResolvers<void>();
  const putRelease = Promise.withResolvers<void>();
  const idb = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseFirstGetAll) {
        pauseFirstGetAll = false;
        putPaused.resolve();
        await putRelease.promise;
      }
    },
  });

  const staleV1 = makeReport({
    id: 'rep-inmem-auth',
    analyst_disposition: 'unreviewed',
    current_disposition: null,
    eligible_for_handoff: false,
  });
  const freshV2 = makeReport({
    id: 'rep-inmem-auth',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
  });

  // Seed stale v1 into IDB, then open a cold cache instance (empty memory).
  await new LocalReportCache({ idbFactory: idb.factory }).put('userA', staleV1, true);
  const replica = new LocalReportCache({ idbFactory: idb.factory });

  // put(freshV2) updates memory + keyEpoch=1, then pauses inside readAllFromIdb.
  pauseFirstGetAll = true;
  const pendingPut = replica.put('userA', freshV2, true);
  await putPaused.promise;

  // Concurrent reconcileWithSummaries([freshV2]) sees freshV2 in memory and staleV1 still in IDB.
  await replica.reconcileWithSummaries('userA', [toSummary(freshV2)]);

  putRelease.resolve();
  await pendingPut;

  assert.equal((await replica.get('userA', freshV2.id))?.analyst_disposition, 'accepted');
  const reopened = new LocalReportCache({ idbFactory: idb.factory });
  assert.equal((await reopened.get('userA', freshV2.id))?.analyst_disposition, 'accepted');
});

test('putMany trimming cannot delete a concurrently refreshed entry under Schedule A or Schedule B while still trimming genuinely expired/LRU entries', async () => {
  const maxAgeMs = 1_000;
  let nowMs = 10_000;

  // --- Schedule A: r1Old expired in IDB; put(r2) snapshots r1Old and pauses in afterGetAll;
  //     concurrent put(r1Fresh) completes; put(r2) resumes and must NOT delete r1Fresh from IDB.
  let pauseScheduleA = false;
  const schedASnapshot = Promise.withResolvers<void>();
  const schedARelease = Promise.withResolvers<void>();
  const idbA = createMockReplicaIndexedDB({
    afterGetAll: async () => {
      if (pauseScheduleA) {
        pauseScheduleA = false;
        schedASnapshot.resolve();
        await schedARelease.promise;
      }
    },
  });

  const r1Old = makeReport({ id: 'rep-1', tool_name: 'Old R1' });
  const r1Fresh = makeReport({ id: 'rep-1', tool_name: 'Fresh R1' });
  const r2 = makeReport({ id: 'rep-2', tool_name: 'Report 2' });
  const r3Expired = makeReport({ id: 'rep-3', tool_name: 'Expired R3' });

  await new LocalReportCache({ idbFactory: idbA.factory, maxAgeMs, now: () => nowMs }).putMany(
    'userA',
    [r1Old, r3Expired],
    true,
  );
  nowMs += 5_000; // Both rep-1 and rep-3 in IDB are now expired.

  const replicaA = new LocalReportCache({ idbFactory: idbA.factory, maxAgeMs, now: () => nowMs });
  pauseScheduleA = true;
  const pendingPutR2 = replicaA.put('userA', r2, true);
  await schedASnapshot.promise;

  // Concurrent refresh of rep-1 completes before put(r2) resumes.
  await replicaA.put('userA', r1Fresh, true);
  schedARelease.resolve();
  await pendingPutR2;

  const reopenedA = new LocalReportCache({ idbFactory: idbA.factory, maxAgeMs, now: () => nowMs });
  assert.equal((await reopenedA.get('userA', 'rep-1'))?.tool_name, 'Fresh R1');
  assert.equal((await reopenedA.get('userA', 'rep-2'))?.tool_name, 'Report 2');
  // Genuinely expired rep-3 was still trimmed from IDB.
  assert.equal(await reopenedA.get('userA', 'rep-3'), null);
  assert.equal(
    idbA.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)?.has('userA:rep-3'),
    false,
  );

  // --- Schedule B: r1Old expired in IDB; put(r1Fresh) starts first (updates memory + keyEpoch=1,
  //     paused in onGetAll); put(r2) starts second, snapshots r1Old and pauses in afterGetAll;
  //     put(r1Fresh) finishes writing to IDB; put(r2) resumes and must NOT delete r1Fresh.
  let pauseR1OnGetAll = false;
  let pauseR2AfterGetAll = false;
  const r1Paused = Promise.withResolvers<void>();
  const r1Release = Promise.withResolvers<void>();
  const r2Snapshotted = Promise.withResolvers<void>();
  const r2Release = Promise.withResolvers<void>();
  const idbB = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseR1OnGetAll) {
        pauseR1OnGetAll = false;
        r1Paused.resolve();
        await r1Release.promise;
      }
    },
    afterGetAll: async () => {
      if (pauseR2AfterGetAll) {
        pauseR2AfterGetAll = false;
        r2Snapshotted.resolve();
        await r2Release.promise;
      }
    },
  });

  nowMs = 10_000;
  await new LocalReportCache({ idbFactory: idbB.factory, maxAgeMs, now: () => nowMs }).put(
    'userA',
    r1Old,
    true,
  );
  nowMs += 5_000; // r1Old in IDB is now expired.

  const replicaB = new LocalReportCache({ idbFactory: idbB.factory, maxAgeMs, now: () => nowMs });
  pauseR1OnGetAll = true;
  const pendingPutR1 = replicaB.put('userA', r1Fresh, true);
  await r1Paused.promise;

  pauseR2AfterGetAll = true;
  const pendingPutR2B = replicaB.put('userA', r2, true);
  await r2Snapshotted.promise;

  r1Release.resolve();
  await pendingPutR1;

  r2Release.resolve();
  await pendingPutR2B;

  const reopenedB = new LocalReportCache({ idbFactory: idbB.factory, maxAgeMs, now: () => nowMs });
  assert.equal((await reopenedB.get('userA', 'rep-1'))?.tool_name, 'Fresh R1');
  assert.equal((await reopenedB.get('userA', 'rep-2'))?.tool_name, 'Report 2');

  // --- Normal maxEntries LRU eviction still removes oldest record from both memory and IDB.
  const idbLru = createMockReplicaIndexedDB();
  let lruNow = 20_000;
  const lruCache = new LocalReportCache({
    idbFactory: idbLru.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => lruNow,
  });
  await lruCache.put('userA', makeReport({ id: 'lru-1' }), true);
  lruNow += 100;
  await lruCache.put('userA', makeReport({ id: 'lru-2' }), true);
  lruNow += 100;
  await lruCache.put('userA', makeReport({ id: 'lru-3' }), true);

  const reopenedLru = new LocalReportCache({
    idbFactory: idbLru.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => lruNow,
  });
  assert.equal(await reopenedLru.get('userA', 'lru-1'), null);
  assert.equal((await reopenedLru.get('userA', 'lru-2'))?.id, 'lru-2');
  assert.equal((await reopenedLru.get('userA', 'lru-3'))?.id, 'lru-3');
});

test('unified keyEpoch invariant enforces fail-closed reconcile over get hydration, partial-memory maxEntries trim, and paused-put LRU eviction', async () => {
  // Case 1: reconcileWithSummaries([revoked]) racing get(staleApproved) evicts staleApproved from BOTH memory and IDB.
  let pauseReconcileRead = false;
  const reconcilePaused = Promise.withResolvers<void>();
  const reconcileRelease = Promise.withResolvers<void>();
  const idb1 = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseReconcileRead) {
        pauseReconcileRead = false;
        reconcilePaused.resolve();
        await reconcileRelease.promise;
      }
    },
  });
  const staleApproved = makeReport({
    id: 'rep-revoke-race',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
  });
  const revokedSummary = toSummary(
    makeReport({
      id: 'rep-revoke-race',
      analyst_disposition: 'rejected',
      eligible_for_handoff: false,
    }),
  );

  await new LocalReportCache({ idbFactory: idb1.factory }).put('userA', staleApproved, true);
  const replica1 = new LocalReportCache({ idbFactory: idb1.factory });

  pauseReconcileRead = true;
  const pendingReconcile = replica1.reconcileWithSummaries('userA', [revokedSummary]);
  await reconcilePaused.promise;

  // Read-only get hydrates staleApproved into memory without bumping keyEpoch.
  assert.equal((await replica1.get('userA', staleApproved.id))?.analyst_disposition, 'accepted');
  reconcileRelease.resolve();
  await pendingReconcile;

  assert.equal(await replica1.get('userA', staleApproved.id), null);
  const reopened1 = new LocalReportCache({ idbFactory: idb1.factory });
  assert.equal(await reopened1.get('userA', staleApproved.id), null);

  // Case 2: sequential maxEntries=2 with partially hydrated memory {r1} + IDB {r1, r2} + put(r3) => idbSize === 2.
  const idb2 = createMockReplicaIndexedDB();
  let t2 = 10_000;
  const seeder2 = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => t2,
  });
  await seeder2.put('userA', makeReport({ id: 'p-1' }), true);
  t2 += 100;
  await seeder2.put('userA', makeReport({ id: 'p-2' }), true);

  const partial = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => t2,
  });
  // Hydrate ONLY p-1 into memory (memory.size === 1 <= maxEntries), then write p-3 (memory.size === 2 <= maxEntries).
  assert.equal((await partial.get('userA', 'p-1'))?.id, 'p-1');
  t2 += 100;
  await partial.put('userA', makeReport({ id: 'p-3' }), true);

  const rawStore2 = idb2.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  assert.equal(rawStore2.size, 2);
  assert.equal(rawStore2.has('userA:p-1'), false);
  assert.equal(rawStore2.has('userA:p-2'), true);
  assert.equal(rawStore2.has('userA:p-3'), true);
  assert.equal(await partial.get('userA', 'p-1'), null);

  // Case 3: paused put(r1) (already past readAllFromIdb, paused before writeIndexedDbStore tx)
  // evicted from memory by put(r2) + put(r3) (maxEntries=2) cannot resurrect r1 into IDB.
  const r1Paused = Promise.withResolvers<void>();
  const r1Release = Promise.withResolvers<void>();
  let pauseNextWriteOpen = false;
  const idb3 = createMockReplicaIndexedDB({
    onOpen: async (openIndex) => {
      // Open 1 is r1's readAllFromIdb; open 2 is r1's writeIndexedDbStore.
      if (pauseNextWriteOpen && openIndex === 2) {
        pauseNextWriteOpen = false;
        r1Paused.resolve();
        await r1Release.promise;
      }
    },
  });
  let t3 = 30_000;
  const replica3 = new LocalReportCache({
    idbFactory: idb3.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => t3,
  });
  pauseNextWriteOpen = true;
  const pendingR1 = replica3.put('userA', makeReport({ id: 'e-1' }), true);
  await r1Paused.promise;

  t3 += 100;
  await replica3.put('userA', makeReport({ id: 'e-2' }), true);
  t3 += 100;
  await replica3.put('userA', makeReport({ id: 'e-3' }), true);

  r1Release.resolve();
  await pendingR1;

  const rawStore3 = idb3.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  assert.equal(rawStore3.size, 2);
  assert.equal(rawStore3.has('userA:e-1'), false);
  assert.equal(await replica3.get('userA', 'e-1'), null);
  const reopened3 = new LocalReportCache({
    idbFactory: idb3.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => t3,
  });
  assert.equal(await reopened3.get('userA', 'e-1'), null);
  assert.equal((await reopened3.get('userA', 'e-2'))?.id, 'e-2');
  assert.equal((await reopened3.get('userA', 'e-3'))?.id, 'e-3');

  // Case 4: get() started while clearUser() or evict() is still deleting IDB never resurrects cleared/evicted records.
  let pauseEvictOpen = false;
  const evictOpenPaused = Promise.withResolvers<void>();
  const evictOpenRelease = Promise.withResolvers<void>();
  let pauseClearRead = false;
  const clearPaused = Promise.withResolvers<void>();
  const clearRelease = Promise.withResolvers<void>();
  const idb4 = createMockReplicaIndexedDB({
    onOpen: async () => {
      if (pauseEvictOpen) {
        pauseEvictOpen = false;
        evictOpenPaused.resolve();
        await evictOpenRelease.promise;
      }
    },
    onGetAll: async () => {
      if (pauseClearRead) {
        pauseClearRead = false;
        clearPaused.resolve();
        await clearRelease.promise;
      }
    },
  });
  const cache4 = new LocalReportCache({ idbFactory: idb4.factory });
  await cache4.put('userA', makeReport({ id: 'clr-1' }), true);
  await cache4.put('userA', makeReport({ id: 'ev-1' }), true);

  // Subcase 4a: evict() tombstones ev-1 before IDB open/delete completes; concurrent get() returns null.
  pauseEvictOpen = true;
  const pendingEvict = cache4.evict('userA', 'ev-1');
  await evictOpenPaused.promise;
  assert.equal(await cache4.get('userA', 'ev-1'), null);
  evictOpenRelease.resolve();
  await pendingEvict;
  assert.equal(await cache4.get('userA', 'ev-1'), null);

  // Subcase 4b: clearUser() blocks concurrent get() until IDB delete finishes; clr-1 is not resurrected.
  pauseClearRead = true;
  const pendingClear = cache4.clearUser('userA');
  await clearPaused.promise;
  const getDuringClear = cache4.get('userA', 'clr-1');
  clearRelease.resolve();
  await pendingClear;
  assert.equal(await getDuringClear, null);
  assert.equal(await cache4.get('userA', 'clr-1'), null);
});

test('mid-putMany TTL expiry, cross-user memEvicted on clearUser, and chained clearAll preserve IDB bounds and parity', async () => {
  // 1. Mid-putMany TTL expiry overwriting an existing IDB key deletes the old record and keeps bounds intact.
  let pauseOverwriteRead = false;
  const overwritePaused = Promise.withResolvers<void>();
  const overwriteRelease = Promise.withResolvers<void>();
  const idb1 = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseOverwriteRead) {
        pauseOverwriteRead = false;
        overwritePaused.resolve();
        await overwriteRelease.promise;
      }
    },
  });
  let now1 = 10_000;
  const cache1 = new LocalReportCache({
    idbFactory: idb1.factory,
    maxAgeMs: 1_000,
    maxEntries: 2,
    now: () => now1,
  });
  await cache1.put('userA', makeReport({ id: 'ttl-1', tool_name: 'Old TTL' }), true);
  now1 += 100;
  pauseOverwriteRead = true;
  const pendingOverwrite = cache1.put('userA', makeReport({ id: 'ttl-1', tool_name: 'Expiring TTL' }), true);
  await overwritePaused.promise;
  // Advance clock past maxAgeMs while readAllFromIdb is paused.
  now1 += 1_500;
  overwriteRelease.resolve();
  await pendingOverwrite;

  const rawStore1 = idb1.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  assert.equal(rawStore1.has('userA:ttl-1'), false);
  await cache1.put('userA', makeReport({ id: 'ttl-2' }), true);
  now1 += 10;
  await cache1.put('userA', makeReport({ id: 'ttl-3' }), true);
  assert.equal(rawStore1.size, 2);
  assert.equal(await cache1.get('userA', 'ttl-1'), null);

  // 2. Cross-user memEvicted in put(userA) is still flushed from IDB even if clearUser(userA) runs mid-put.
  let pauseCrossUserRead = false;
  const crossUserPaused = Promise.withResolvers<void>();
  const crossUserRelease = Promise.withResolvers<void>();
  const idb2 = createMockReplicaIndexedDB({
    onGetAll: async () => {
      if (pauseCrossUserRead) {
        pauseCrossUserRead = false;
        crossUserPaused.resolve();
        await crossUserRelease.promise;
      }
    },
  });
  let now2 = 20_000;
  const cache2 = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => now2,
  });
  await cache2.put('userB', makeReport({ id: 'b-1', tool_name: 'B1' }), true);
  now2 += 100;
  await cache2.put('userB', makeReport({ id: 'b-2', tool_name: 'B2' }), true);
  now2 += 100;

  // put(userA, a-1) synchronously evicts userB:b-1 via memEvicted, then pauses in readAllFromIdb.
  pauseCrossUserRead = true;
  const pendingUserAPut = cache2.put('userA', makeReport({ id: 'a-1', tool_name: 'A1' }), true);
  await crossUserPaused.promise;

  // clearUser(userA) bumps userEpoch[userA] while userA's put is paused.
  await cache2.clearUser('userA');
  crossUserRelease.resolve();
  await pendingUserAPut;

  const rawStore2 = idb2.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  assert.equal(rawStore2.has('userA:a-1'), false);
  assert.equal(rawStore2.has('userB:b-1'), false);
  assert.equal(rawStore2.has('userB:b-2'), true);
  assert.equal(await cache2.get('userB', 'b-1'), null);
  const reopened2 = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => now2,
  });
  assert.equal(await reopened2.get('userB', 'b-1'), null);
  assert.equal((await reopened2.get('userB', 'b-2'))?.tool_name, 'B2');

  // 3. Delayed clearAll() #1 resuming after clearAll() #2 + put(userB, freshB1) cannot wipe freshB1.
  let pauseFirstClearOpen = false;
  const firstClearPaused = Promise.withResolvers<void>();
  const firstClearRelease = Promise.withResolvers<void>();
  const idb3 = createMockReplicaIndexedDB({
    onOpen: async () => {
      if (pauseFirstClearOpen) {
        pauseFirstClearOpen = false;
        firstClearPaused.resolve();
        await firstClearRelease.promise;
      }
    },
  });
  const cache3 = new LocalReportCache({ idbFactory: idb3.factory });
  await cache3.put('userA', makeReport({ id: 'old-a1' }), true);

  pauseFirstClearOpen = true;
  const pendingClear1 = cache3.clearAll();
  await firstClearPaused.promise;

  // Second clearAll() chains after clear1 and bumps generation; subsequent put waits on pendingClear.
  const pendingClear2 = cache3.clearAll();
  const pendingFreshPut = cache3.put('userB', makeReport({ id: 'fresh-b1', tool_name: 'Fresh B1' }), true);

  // Yield enough microtasks that an unchained clearAll() #2 + put() would finish before clear1 resumes.
  for (let tick = 0; tick < 20; tick += 1) {
    await Promise.resolve();
  }
  firstClearRelease.resolve();
  await Promise.all([pendingClear1, pendingClear2, pendingFreshPut]);

  const reopened3 = new LocalReportCache({ idbFactory: idb3.factory });
  assert.equal(await reopened3.get('userA', 'old-a1'), null);
  assert.equal((await reopened3.get('userB', 'fresh-b1'))?.tool_name, 'Fresh B1');
});

test('transient IDB putMany faults, bounded read hydration, and mid-read TTL expiry self-heal without stranding stale entries', async () => {
  // 1. Transient putMany IDB failure leaves stale v1Accepted in IDB while memory holds v2NeedsRevision;
  //    once IDB recovers, reconcileWithSummaries purges stale IDB entry without evicting valid memory.
  let failWrites = false;
  const idb1 = createMockReplicaIndexedDB({
    shouldFailWriteTx: () => failWrites,
  });
  const cache1 = new LocalReportCache({ idbFactory: idb1.factory });
  const v1Accepted = makeReport({
    id: 'rep-fault-1',
    tool_name: 'v1-accepted',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
  });
  const v2NeedsRevision = makeReport({
    id: 'rep-fault-1',
    tool_name: 'v2-needs-revision',
    analyst_disposition: 'needs_revision',
    eligible_for_handoff: false,
  });
  await cache1.put('userA', v1Accepted, true);

  failWrites = true;
  await cache1.put('userA', v2NeedsRevision, true);
  // Memory holds v2NeedsRevision while IDB still holds stale v1Accepted.
  assert.equal((await cache1.get('userA', 'rep-fault-1'))?.analyst_disposition, 'needs_revision');
  const rawStore1 = idb1.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  assert.equal(
    (rawStore1.get('userA:rep-fault-1') as { report: ReportDetail }).report.analyst_disposition,
    'accepted',
  );

  // IDB recovers: reconcileWithSummaries must purge stale v1Accepted from IDB while keeping valid memory.
  failWrites = false;
  const purged = await cache1.reconcileWithSummaries('userA', [toSummary(v2NeedsRevision)]);
  assert.equal(purged, 1);
  assert.equal((await cache1.get('userA', 'rep-fault-1'))?.analyst_disposition, 'needs_revision');
  assert.equal(rawStore1.has('userA:rep-fault-1'), false);
  const reopened1 = new LocalReportCache({ idbFactory: idb1.factory });
  assert.equal(await reopened1.get('userA', 'rep-fault-1'), null);

  // Also verify resolveMatchingSummaries self-heals a stranded stale IDB entry when memory is valid.
  await new LocalReportCache({ idbFactory: idb1.factory }).put('userA', v1Accepted, true);
  const cache1b = new LocalReportCache({ idbFactory: idb1.factory });
  failWrites = true;
  await cache1b.put('userA', v2NeedsRevision, true);
  failWrites = false;
  const resolved1b = await cache1b.resolveMatchingSummaries(
    'userA',
    [toSummary(v2NeedsRevision), toSummary(makeReport({ id: 'rep-missing-triggers-idb' }))],
    { includeContent: true },
  );
  assert.equal(resolved1b.hits.get('rep-fault-1')?.analyst_disposition, 'needs_revision');
  assert.equal(rawStore1.has('userA:rep-fault-1'), false);

  // 2. Cold reopen + transient putMany IDB failure + get / resolveMatchingSummaries hydration stays <= maxEntries.
  let failReads = false;
  const idb2 = createMockReplicaIndexedDB({
    shouldFailGetAll: () => failReads,
  });
  let now2 = 20_000;
  const seeder2 = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => now2,
  });
  await seeder2.put('userA', makeReport({ id: 'h-1' }), true);
  now2 += 100;
  await seeder2.put('userA', makeReport({ id: 'h-2' }), true);
  now2 += 100;

  const cold2 = new LocalReportCache({
    idbFactory: idb2.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: () => now2,
  });
  failReads = true;
  await cold2.put('userA', makeReport({ id: 'h-3' }), true);
  now2 += 100;
  await cold2.put('userA', makeReport({ id: 'h-4' }), true);
  failReads = false;

  const mem2 = (cold2 as unknown as { memory: Map<string, unknown> }).memory;
  assert.equal((await cold2.get('userA', 'h-1'))?.id, 'h-1');
  assert.ok(mem2.size <= 2, `get() hydration exceeded maxEntries: ${mem2.size}`);

  await cold2.resolveMatchingSummaries(
    'userA',
    [toSummary(makeReport({ id: 'h-1' })), toSummary(makeReport({ id: 'h-2' }))],
    { includeContent: true },
  );
  assert.ok(mem2.size <= 2, `resolveMatchingSummaries() hydration exceeded maxEntries: ${mem2.size}`);

  // 3. Mid-resolveMatchingSummaries and mid-reconcileWithSummaries clock jump past maxAgeMs expires entries.
  let now3 = 30_000;
  let jumpOnGetAll = false;
  const idb3 = createMockReplicaIndexedDB({
    onGetAll: () => {
      if (jumpOnGetAll) {
        jumpOnGetAll = false;
        now3 += 2_000;
      }
    },
  });
  const seed3 = new LocalReportCache({
    idbFactory: idb3.factory,
    maxAgeMs: 1_000,
    now: () => now3,
  });
  const expReport = makeReport({ id: 'exp-mid-read' });
  await seed3.put('userA', expReport, true);

  const coldResolve = new LocalReportCache({
    idbFactory: idb3.factory,
    maxAgeMs: 1_000,
    now: () => now3,
  });
  jumpOnGetAll = true;
  const res3 = await coldResolve.resolveMatchingSummaries('userA', [toSummary(expReport)], {
    includeContent: true,
  });
  assert.equal(res3.hits.size, 0);
  assert.equal(res3.misses.length, 1);
  assert.equal(idb3.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!.has('userA:exp-mid-read'), false);

  // Re-seed and test mid-reconcileWithSummaries clock jump.
  await seed3.put('userA', expReport, true);
  const coldReconcile = new LocalReportCache({
    idbFactory: idb3.factory,
    maxAgeMs: 1_000,
    now: () => now3,
  });
  jumpOnGetAll = true;
  const evictedCount = await coldReconcile.reconcileWithSummaries('userA', [toSummary(expReport)]);
  assert.equal(evictedCount, 1);
  assert.equal(idb3.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!.has('userA:exp-mid-read'), false);
});

test('same-ms read hydration protects active in-flight puts and pre-read inFlightPuts snapshot prevents TOCTOU deletion', async () => {
  // 1. Same-ms (now = 300, maxEntries = 2) cold reopen:
  //    putM(userM:r3) finishes readAllFromIdb([userZ:r2]) and pauses at writeIndexedDbStore open;
  //    putP(userP:r4) starts and pauses in readAllFromIdb; get(userZ, r2) hydrates while memory is full;
  //    then putP and putM finish — both rawStore.size and memory.size MUST stay <= 2!
  const putMWritePaused = Promise.withResolvers<void>();
  const putMWriteRelease = Promise.withResolvers<void>();
  const putPReadPaused = Promise.withResolvers<void>();
  const putPReadRelease = Promise.withResolvers<void>();
  let pausePutMWriteOpen = false;
  let pausePutPRead = false;

  const idb1 = createMockReplicaIndexedDB({
    onOpen: async (openIndex) => {
      // Seed put uses opens 1 & 2; putM uses open 3 (getAll) & open 4 (writeIndexedDbStore).
      if (pausePutMWriteOpen && openIndex === 4) {
        pausePutMWriteOpen = false;
        putMWritePaused.resolve();
        await putMWriteRelease.promise;
      }
    },
    onGetAll: async () => {
      if (pausePutPRead) {
        pausePutPRead = false;
        putPReadPaused.resolve();
        await putPReadRelease.promise;
      }
    },
  });

  const fixedNow = () => 300;
  const seeder = new LocalReportCache({
    idbFactory: idb1.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: fixedNow,
  });
  await seeder.put('userZ', makeReport({ id: 'r2', tool_name: 'Z-r2' }), true);

  // Cold reopen at the exact same 1ms timestamp.
  const cache1 = new LocalReportCache({
    idbFactory: idb1.factory,
    maxAgeMs: 60_000,
    maxEntries: 2,
    now: fixedNow,
  });

  pausePutMWriteOpen = true;
  const pendingPutM = cache1.put('userM', makeReport({ id: 'r3', tool_name: 'M-r3' }), true);
  await putMWritePaused.promise;

  // Start second concurrent put (userP:r4) while putM is paused before its IDB write tx.
  pausePutPRead = true;
  const pendingPutP = cache1.put('userP', makeReport({ id: 'r4', tool_name: 'P-r4' }), true);
  await putPReadPaused.promise;

  // Hydrate userZ:r2 while memory is already full with active in-flight puts {userM:r3, userP:r4}.
  assert.equal((await cache1.get('userZ', 'r2'))?.tool_name, 'Z-r2');

  // Release putP first, then putM: putP sees putM via memory + inFlightPuts and evicts userM:r3 cleanly.
  putPReadRelease.resolve();
  await pendingPutP;
  putMWriteRelease.resolve();
  await pendingPutM;

  const rawStore1 = idb1.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  const mem1 = (cache1 as unknown as { memory: Map<string, unknown> }).memory;
  assert.ok(rawStore1.size <= 2, `IDB size exceeded maxEntries=2: ${rawStore1.size}`);
  assert.ok(mem1.size <= 2, `memory size exceeded maxEntries=2: ${mem1.size}`);

  // 2a. Pre-read vs post-read TOCTOU on inFlightPuts in reconcileWithSummaries:
  //     put(userA, v2) is paused before writeIndexedDbStore while reconcileWithSummaries reads v1 in readAllFromIdb;
  //     put(userA, v2) then commits and clears inFlightPuts BEFORE reconcileWithSummaries resumes.
  const v1 = makeReport({
    id: 'rep-toctou',
    tool_name: 'v1-old',
    analyst_disposition: 'unreviewed',
    eligible_for_handoff: false,
    current_disposition: null,
  });
  const v2 = makeReport({
    id: 'rep-toctou',
    tool_name: 'v2-fresh',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
  });

  let pausePutWriteOpen = false;
  let pauseReconcileAfterGetAll = false;
  const putWriteOpenPaused = Promise.withResolvers<void>();
  const putWriteOpenRelease = Promise.withResolvers<void>();
  const reconcileAfterGetAllPaused = Promise.withResolvers<void>();
  const reconcileAfterGetAllRelease = Promise.withResolvers<void>();

  const idb2 = createMockReplicaIndexedDB({
    onOpen: async (openIndex) => {
      // Seed put uses opens 1 (getAll) & 2 (write); v2 put uses opens 3 (getAll) & 4 (write).
      if (pausePutWriteOpen && openIndex === 4) {
        pausePutWriteOpen = false;
        putWriteOpenPaused.resolve();
        await putWriteOpenRelease.promise;
      }
    },
    afterGetAll: async () => {
      if (pauseReconcileAfterGetAll) {
        pauseReconcileAfterGetAll = false;
        reconcileAfterGetAllPaused.resolve();
        await reconcileAfterGetAllRelease.promise;
      }
    },
  });

  const cache2 = new LocalReportCache({ idbFactory: idb2.factory });
  await cache2.put('userA', v1, true);

  pausePutWriteOpen = true;
  const pendingPutV2 = cache2.put('userA', v2, true);
  await putWriteOpenPaused.promise;

  // Start reconcileWithSummaries while put(v2) is in flight; pause reconcile right after reading stale v1.
  pauseReconcileAfterGetAll = true;
  const pendingReconcile = cache2.reconcileWithSummaries('userA', [toSummary(v2)]);
  await reconcileAfterGetAllPaused.promise;

  // Let put(v2) commit v2 to IDB and remove its inFlightPuts token BEFORE reconcile resumes.
  putWriteOpenRelease.resolve();
  await pendingPutV2;

  // Now resume reconcileWithSummaries: it must NOT delete freshly committed v2 from IDB!
  reconcileAfterGetAllRelease.resolve();
  const evicted = await pendingReconcile;
  assert.equal(evicted, 0);

  const reopened2 = new LocalReportCache({ idbFactory: idb2.factory });
  assert.equal((await reopened2.get('userA', 'rep-toctou'))?.tool_name, 'v2-fresh');

  // 2b. Same pre-read inFlightPuts TOCTOU protection for resolveMatchingSummaries.
  let pausePutWriteOpenB = false;
  let pauseResolveAfterGetAllB = false;
  const putWriteOpenPausedB = Promise.withResolvers<void>();
  const putWriteOpenReleaseB = Promise.withResolvers<void>();
  const resolveAfterGetAllPausedB = Promise.withResolvers<void>();
  const resolveAfterGetAllReleaseB = Promise.withResolvers<void>();

  const idb2b = createMockReplicaIndexedDB({
    onOpen: async (openIndex) => {
      if (pausePutWriteOpenB && openIndex === 4) {
        pausePutWriteOpenB = false;
        putWriteOpenPausedB.resolve();
        await putWriteOpenReleaseB.promise;
      }
    },
    afterGetAll: async () => {
      if (pauseResolveAfterGetAllB) {
        pauseResolveAfterGetAllB = false;
        resolveAfterGetAllPausedB.resolve();
        await resolveAfterGetAllReleaseB.promise;
      }
    },
  });

  const cache2b = new LocalReportCache({ idbFactory: idb2b.factory });
  await cache2b.put('userA', v1, true);

  pausePutWriteOpenB = true;
  const pendingPutV2B = cache2b.put('userA', v2, true);
  await putWriteOpenPausedB.promise;

  pauseResolveAfterGetAllB = true;
  const pendingResolve = cache2b.resolveMatchingSummaries(
    'userA',
    [toSummary(v2), toSummary(makeReport({ id: 'rep-triggers-idb-scan' }))],
    { includeContent: true },
  );
  await resolveAfterGetAllPausedB.promise;

  putWriteOpenReleaseB.resolve();
  await pendingPutV2B;

  resolveAfterGetAllReleaseB.resolve();
  const resolved = await pendingResolve;
  assert.equal(resolved.hits.get('rep-toctou')?.tool_name, 'v2-fresh');

  const reopened2b = new LocalReportCache({ idbFactory: idb2b.factory });
  assert.equal((await reopened2b.get('userA', 'rep-toctou'))?.tool_name, 'v2-fresh');
});

test('300-trial fault-injected 3-user chaos simulation recovers cleanly with zero stale dispositions and bounded memory/IDB', async () => {
  function makeRng(seed: number) {
    let state = seed >>> 0;
    return () => {
      state = (Math.imul(1664525, state) + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
  }

  async function yieldTicks(count: number) {
    for (let i = 0; i < count; i += 1) {
      await Promise.resolve();
    }
  }

  const maxEntries = 3;
  const maxAgeMs = 1_000;
  const users = ['userA', 'userB', 'userC'] as const;
  const reportIds = ['sim-1', 'sim-2', 'sim-3', 'sim-4'];
  const dispositions = ['unreviewed', 'accepted', 'needs_revision', 'rejected'] as const;

  for (let trial = 0; trial < 300; trial += 1) {
    const rng = makeRng(20261228 + trial * 313);
    let nowMs = 50_000;
    let faultsEnabled = true;
    const randomDelay = () => yieldTicks(Math.floor(rng() * 4));
    const idb = createMockReplicaIndexedDB({
      onOpen: randomDelay,
      onGet: randomDelay,
      onGetAll: randomDelay,
      afterGetAll: randomDelay,
      onWriteTx: randomDelay,
      afterWriteTx: randomDelay,
      shouldFailOpen: () => faultsEnabled && rng() < 0.08,
      shouldFailGetAll: () => faultsEnabled && rng() < 0.12,
      shouldFailGet: () => faultsEnabled && rng() < 0.12,
      shouldFailWriteTx: () => faultsEnabled && rng() < 0.14,
    });
    let cache = new LocalReportCache({
      idbFactory: idb.factory,
      maxAgeMs,
      maxEntries,
      now: () => nowMs,
    });

    const serverRevision = new Map<string, number>();
    for (const u of users) {
      for (const id of reportIds) {
        serverRevision.set(`${u}:${id}`, 0);
      }
    }

    const buildForRev = (userId: string, id: string, rev: number): ReportDetail => {
      const disp = dispositions[rev % dispositions.length];
      return makeReport({
        id,
        tool_name: `${userId}-${id}-v${rev}`,
        evaluation_attempts: 1 + Math.floor(rev / dispositions.length),
        analyst_disposition: disp,
        eligible_for_handoff: disp === 'accepted',
        current_disposition:
          disp === 'unreviewed'
            ? null
            : {
                id: `disp-${userId}-${id}-${rev}`,
                disposition: disp,
                note: `v${rev}`,
                evaluation_attempt: 1 + Math.floor(rev / dispositions.length),
                created_at: '2026-12-27T00:00:00.000Z',
                is_current: true,
              },
      });
    };

    const runFaultOp = async () => {
      const stagger = Math.floor(rng() * 3);
      const userId = users[Math.floor(rng() * users.length)];
      const id = reportIds[Math.floor(rng() * reportIds.length)];
      const pick = rng();
      await yieldTicks(stagger);
      nowMs += rng() < 0.14 ? maxAgeMs + 10 : 1 + Math.floor(rng() * 20);
      if (pick < 0.34) {
        const rev = (serverRevision.get(`${userId}:${id}`) ?? 0) + 1;
        serverRevision.set(`${userId}:${id}`, rev);
        await cache.put(userId, buildForRev(userId, id, rev), true);
        return;
      }
      if (pick < 0.48) {
        await cache.get(userId, id);
        return;
      }
      if (pick < 0.6) {
        await cache.evict(userId, id);
        return;
      }
      if (pick < 0.76) {
        const subset = reportIds
          .filter(() => rng() < 0.6)
          .map((rid) => toSummary(buildForRev(userId, rid, serverRevision.get(`${userId}:${rid}`) ?? 0)));
        if (subset.length > 0) {
          await cache.reconcileWithSummaries(userId, subset);
        }
        return;
      }
      if (pick < 0.88) {
        const subset = reportIds
          .filter(() => rng() < 0.6)
          .map((rid) => toSummary(buildForRev(userId, rid, serverRevision.get(`${userId}:${rid}`) ?? 0)));
        if (subset.length > 0) {
          await cache.resolveMatchingSummaries(userId, subset, { includeContent: true });
        }
        return;
      }
      if (pick < 0.95) {
        await cache.clearUser(userId);
        return;
      }
      await cache.clearAll();
    };

    for (let wave = 0; wave < 3; wave += 1) {
      if (wave > 0 && rng() < 0.35) {
        cache = new LocalReportCache({
          idbFactory: idb.factory,
          maxAgeMs,
          maxEntries,
          now: () => nowMs,
        });
      }
      const opCount = 6 + Math.floor(rng() * 5);
      const ops: Promise<unknown>[] = [];
      for (let i = 0; i < opCount; i += 1) {
        ops.push(runFaultOp());
      }
      await Promise.all(ops);
    }

    // IDB recovers; reconcile all 3 users against final server summaries.
    faultsEnabled = false;
    for (const userId of users) {
      const finalSummaries = reportIds.map((rid) =>
        toSummary(buildForRev(userId, rid, serverRevision.get(`${userId}:${rid}`) ?? 0)),
      );
      await cache.reconcileWithSummaries(userId, finalSummaries);
    }

    const rawStore = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME);
    const idbSize = rawStore ? rawStore.size : 0;
    const internals = cache as unknown as {
      memory: Map<string, { cachedAt: number }>;
      inFlightPuts: Map<string, unknown>;
    };
    assert.ok(
      internals.memory.size <= maxEntries,
      `Trial ${trial}: memory.size ${internals.memory.size} exceeded maxEntries ${maxEntries}`,
    );
    assert.ok(
      idbSize <= maxEntries,
      `Trial ${trial}: IDB size ${idbSize} exceeded maxEntries ${maxEntries}`,
    );
    assert.equal(internals.inFlightPuts.size, 0, `Trial ${trial}: leaked inFlightPuts tokens`);

    const reopened = new LocalReportCache({
      idbFactory: idb.factory,
      maxAgeMs,
      maxEntries,
      now: () => nowMs,
    });
    for (const userId of users) {
      for (const id of reportIds) {
        const expected = toSummary(buildForRev(userId, id, serverRevision.get(`${userId}:${id}`) ?? 0));
        const fromCache = await cache.get(userId, id);
        const fromReopened = await reopened.get(userId, id);
        if (fromCache !== null) {
          assert.equal(fromCache.analyst_disposition, expected.analyst_disposition);
        }
        if (fromReopened !== null) {
          assert.equal(fromReopened.analyst_disposition, expected.analyst_disposition);
        }
      }
    }
    assert.ok(
      internals.memory.size <= maxEntries,
      `Trial ${trial}: post-get memory.size ${internals.memory.size} exceeded maxEntries ${maxEntries}`,
    );
  }
});

test('300-trial 2-user seeded concurrent simulation preserves bounds, freshness, tombstone parity, and clearAll ordering', async () => {
  function makeRng(seed: number) {
    let state = seed >>> 0;
    return () => {
      state = (Math.imul(1664525, state) + 1013904223) >>> 0;
      return state / 0x1_0000_0000;
    };
  }

  async function yieldTicks(count: number) {
    for (let i = 0; i < count; i += 1) {
      await Promise.resolve();
    }
  }

  const maxEntries = 3;
  const maxAgeMs = 1_000;
  const users = ['userA', 'userB'] as const;
  const reportIds = ['sim-1', 'sim-2', 'sim-3', 'sim-4'];
  const dispositions = ['unreviewed', 'accepted', 'needs_revision', 'rejected'] as const;

  for (let trial = 0; trial < 300; trial += 1) {
    const rng = makeRng(20261227 + trial * 193);
    let nowMs = 50_000;
    const randomDelay = () => yieldTicks(Math.floor(rng() * 4));
    const idb = createMockReplicaIndexedDB({
      onOpen: randomDelay,
      onGet: randomDelay,
      onGetAll: randomDelay,
      afterGetAll: randomDelay,
      onWriteTx: randomDelay,
      afterWriteTx: randomDelay,
    });
    let cache = new LocalReportCache({
      idbFactory: idb.factory,
      maxAgeMs,
      maxEntries,
      now: () => nowMs,
    });

    const serverRevision = new Map<string, number>();
    for (const u of users) {
      for (const id of reportIds) {
        serverRevision.set(`${u}:${id}`, 0);
      }
    }

    const buildForRev = (userId: string, id: string, rev: number): ReportDetail => {
      const disp = dispositions[rev % dispositions.length];
      return makeReport({
        id,
        tool_name: `${userId}-${id}-v${rev}`,
        evaluation_attempts: 1 + Math.floor(rev / dispositions.length),
        analyst_disposition: disp,
        eligible_for_handoff: disp === 'accepted',
        current_disposition:
          disp === 'unreviewed'
            ? null
            : {
                id: `disp-${userId}-${id}-${rev}`,
                disposition: disp,
                note: `v${rev}`,
                evaluation_attempt: 1 + Math.floor(rev / dispositions.length),
                created_at: '2026-12-27T00:00:00.000Z',
                is_current: true,
              },
      });
    };

    const runRandomOp = async () => {
      const stagger = Math.floor(rng() * 3);
      const userId = users[Math.floor(rng() * users.length)];
      const id = reportIds[Math.floor(rng() * reportIds.length)];
      const pick = rng();
      await yieldTicks(stagger);
      nowMs += rng() < 0.14 ? maxAgeMs + 10 : 1 + Math.floor(rng() * 20);
      if (pick < 0.34) {
        const rev = (serverRevision.get(`${userId}:${id}`) ?? 0) + 1;
        serverRevision.set(`${userId}:${id}`, rev);
        await cache.put(userId, buildForRev(userId, id, rev), true);
        return;
      }
      if (pick < 0.48) {
        await cache.get(userId, id);
        return;
      }
      if (pick < 0.6) {
        await cache.evict(userId, id);
        return;
      }
      if (pick < 0.78) {
        const subset = reportIds
          .filter(() => rng() < 0.6)
          .map((rid) => toSummary(buildForRev(userId, rid, serverRevision.get(`${userId}:${rid}`) ?? 0)));
        if (subset.length > 0) {
          await cache.reconcileWithSummaries(userId, subset);
        }
        return;
      }
      if (pick < 0.92) {
        await cache.clearUser(userId);
        return;
      }
      await cache.clearAll();
    };

    // Run 3 staggered waves mixing 2 users, cold reopens, mid-wave TTL jumps, clearUser, and clearAll.
    for (let wave = 0; wave < 3; wave += 1) {
      if (wave > 0 && rng() < 0.35) {
        cache = new LocalReportCache({
          idbFactory: idb.factory,
          maxAgeMs,
          maxEntries,
          now: () => nowMs,
        });
      }
      const opCount = 6 + Math.floor(rng() * 5);
      const ops: Promise<unknown>[] = [];
      for (let i = 0; i < opCount; i += 1) {
        ops.push(runRandomOp());
      }
      await Promise.all(ops);
    }

    for (const userId of users) {
      const finalSummaries = reportIds.map((rid) =>
        toSummary(buildForRev(userId, rid, serverRevision.get(`${userId}:${rid}`) ?? 0)),
      );
      await cache.reconcileWithSummaries(userId, finalSummaries);
    }

    const rawStore = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME);
    const idbSize = rawStore ? rawStore.size : 0;
    assert.ok(
      idbSize <= maxEntries,
      `Trial ${trial}: IDB size ${idbSize} exceeded maxEntries ${maxEntries}`,
    );

    const reopened = new LocalReportCache({
      idbFactory: idb.factory,
      maxAgeMs,
      maxEntries,
      now: () => nowMs,
    });

    const memMap = (
      cache as unknown as {
        memory: Map<string, { userId: string; report: ReportDetail; cachedAt: number }>;
      }
    ).memory;
    for (const [key, memEntry] of memMap) {
      assert.ok(nowMs - memEntry.cachedAt < maxAgeMs, `Trial ${trial}: expired memory entry ${key}`);
      const idbEntry = await reopened.get(memEntry.userId, memEntry.report.id);
      assert.ok(idbEntry !== null, `Trial ${trial}: memory entry ${key} missing from reopened IDB`);
      assert.equal(
        idbEntry.tool_name,
        memEntry.report.tool_name,
        `Trial ${trial}: memory/IDB revision mismatch on ${key}`,
      );
    }

    for (const userId of users) {
      for (const id of reportIds) {
        const expectedSummary = toSummary(
          buildForRev(userId, id, serverRevision.get(`${userId}:${id}`) ?? 0),
        );
        const fromCache = await cache.get(userId, id);
        const fromReopened = await reopened.get(userId, id);
        assert.equal(
          fromCache?.tool_name ?? null,
          fromReopened?.tool_name ?? null,
          `Trial ${trial}: cache/reopened parity mismatch on ${userId}:${id}`,
        );
        if (fromCache !== null) {
          assert.equal(fromCache.analyst_disposition, expectedSummary.analyst_disposition);
        }
      }
    }
  }
});

test('LocalReportCache validates schemaVersion and fails closed on NaN cachedAt while preserving legacy v0 records', async () => {
  const idb = createMockReplicaIndexedDB();
  const nowMs = 1_750_000_000_000;
  const cache = new LocalReportCache({ idbFactory: idb.factory, now: () => nowMs });
  const legacyReport = makeReport({ id: 'rep-legacy' });
  const futureReport = makeReport({ id: 'rep-future' });
  const nanReport = makeReport({ id: 'rep-nan' });

  await cache.put('userA', legacyReport, true);
  const store = idb.getRawStore(REPORT_REPLICA_DB_NAME, REPORT_REPLICA_STORE_NAME)!;
  const stamped = store.get('userA:rep-legacy') as Record<string, unknown>;
  assert.equal(stamped.schemaVersion, LOCAL_REPORT_CACHE_SCHEMA_VERSION);

  // Legacy unversioned entry (schemaVersion omitted) must still hydrate cleanly.
  const legacyEntry = { ...stamped };
  delete legacyEntry.schemaVersion;
  store.set('userA:rep-legacy', legacyEntry);

  // Future schema version and NaN cachedAt must fail closed and be evicted.
  store.set('userA:rep-future', {
    ...stamped,
    schemaVersion: 99,
    key: 'userA:rep-future',
    reportId: futureReport.id,
    report: futureReport,
  });
  store.set('userA:rep-nan', {
    ...stamped,
    key: 'userA:rep-nan',
    reportId: nanReport.id,
    cachedAt: Number.NaN,
    report: nanReport,
  });

  const reopened = new LocalReportCache({ idbFactory: idb.factory, now: () => nowMs });
  assert.equal((await reopened.get('userA', 'rep-legacy'))?.id, 'rep-legacy');
  assert.equal(await reopened.get('userA', 'rep-future'), null);
  assert.equal(await reopened.get('userA', 'rep-nan'), null);
  assert.equal(store.has('userA:rep-future'), false);
  assert.equal(store.has('userA:rep-nan'), false);
});

test('SentrySearchAPI uses monotonic elapsedMs, links caller AbortSignal, and sends disposition Idempotency-Key', async () => {
  const monoValues = [1000, 1042];
  let monoIdx = 0;
  const origDateNow = Date.now;
  const origWarn = console.warn;
  const warns: unknown[][] = [];
  let dateStep = 0;

  const capturedConfigs: Array<{ signal?: unknown; headers?: Record<string, unknown> }> = [];
  const adapter: AxiosAdapter = async (config) => {
    capturedConfigs.push({
      signal: config.signal,
      headers: config.headers as Record<string, unknown> | undefined,
    });
    if (config.url === '/api/reports') {
      throw new AxiosError('Network Error', 'ERR_NETWORK', config);
    }
    return {
      data: config.url?.includes('/dispositions')
        ? { id: 'ev-1', disposition: 'accepted', note: 'ok', evaluation_attempt: 1, created_at: '2026-12-27T00:00:00Z', is_current: true }
        : { reports: [], pagination: { page: 1, limit: 20, total: 0, pages: 0 } },
      status: 200,
      statusText: 'OK',
      headers: new AxiosHeaders(),
      config,
    };
  };

  const client = new SentrySearchAPI({
    adapter,
    replica: new LocalReportCache({ idbFactory: null }),
    monotonicNow: () => monoValues[Math.min(monoIdx++, monoValues.length - 1)],
  });

  Date.now = () => {
    dateStep += 1;
    return dateStep === 1 ? 1_750_000_060_000 : 1_750_000_000_000; // -60s backward jump
  };
  console.warn = (...args: unknown[]) => {
    warns.push(args);
  };
  try {
    await assert.rejects(() =>
      client.createReport({ tool_name: 'ClockTarget', analysis_type: 'comprehensive' }),
    );
  } finally {
    Date.now = origDateNow;
    console.warn = origWarn;
  }
  assert.equal(warns.length, 1);
  assert.equal((warns[0][1] as { elapsedMs: number }).elapsedMs, 42);

  // Caller AbortSignal links into request signal without aborting the session.
  const controller = new AbortController();
  await client.searchReports({}, 1, 20, undefined, { signal: controller.signal });
  const linkedSignal = capturedConfigs.at(-1)?.signal as AbortSignal;
  assert.equal(linkedSignal.aborted, false);
  controller.abort();
  assert.equal(linkedSignal.aborted, true);

  // Session remains healthy for subsequent request; setActiveUserId still aborts linked signals.
  const controller2 = new AbortController();
  await client.searchReports({}, 1, 20, undefined, { signal: controller2.signal });
  const linkedSignal2 = capturedConfigs.at(-1)?.signal as AbortSignal;
  assert.equal(linkedSignal2.aborted, false);
  client.setActiveUserId('new-user');
  assert.equal(linkedSignal2.aborted, true);

  // appendReportDisposition attaches an Idempotency-Key header (explicit or generated).
  await client.appendReportDisposition('rep-1', 'accepted', 'verified', {
    idempotencyKey: 'disp-explicit-key-000001',
  });
  const explicitHeaders = capturedConfigs.at(-1)?.headers as { get?: (k: string) => unknown } & Record<string, unknown>;
  const explicitKey =
    typeof explicitHeaders?.get === 'function'
      ? explicitHeaders.get('Idempotency-Key')
      : explicitHeaders?.['Idempotency-Key'];
  assert.equal(explicitKey, 'disp-explicit-key-000001');

  await client.appendReportDisposition('rep-1', 'accepted', 'verified');
  const autoHeaders = capturedConfigs.at(-1)?.headers as { get?: (k: string) => unknown } & Record<string, unknown>;
  const autoKey = String(
    typeof autoHeaders?.get === 'function'
      ? autoHeaders.get('Idempotency-Key')
      : autoHeaders?.['Idempotency-Key'] ?? '',
  );
  assert.match(autoKey, /^[A-Za-z0-9._:-]{16,128}$/);
});
