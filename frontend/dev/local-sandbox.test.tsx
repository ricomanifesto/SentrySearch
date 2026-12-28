import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { PathnameContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import {
  SANDBOX_DB_NAME,
  SANDBOX_EXPORT_FORMATS,
  SANDBOX_OVERLAY_SCHEMA_VERSION,
  SANDBOX_STORE_NAME,
  SandboxDispositionError,
  applySandboxDisposition,
  createSandboxSeedReports,
  defaultSandboxQuery,
  exportSandboxPackage,
  loadSandboxReports,
  querySandboxReports,
  recordSandboxDisposition,
  resetSandboxDispositions,
  resolveSelectedSandboxReport,
} from '../src/lib/local-sandbox-store';
import type { ExportConfig } from '../src/lib/api-contracts';
import { ExportHandoffEligibilityError } from '../src/lib/export-readiness';
import { getRecordedConflictCount } from '../src/lib/review-attention';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import { Navigation, isPublicEntryRoute } from '../src/components/layout/navigation';
import LocalSandboxPage from '../src/app/sandbox/page';
import SandboxLayout, { metadata as sandboxMetadata } from '../src/app/sandbox/layout';
import robots from '../src/app/robots';
import sitemap from '../src/app/sitemap';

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

/**
 * Minimal deterministic in-memory IDBFactory double covering the subset of
 * IndexedDB used by local-sandbox-store.ts (open, onupgradeneeded,
 * createObjectStore, transaction, getAll, put, clear).
 */
function createMockIndexedDB(options: { failOpen?: boolean; failTransaction?: boolean } = {}) {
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
                return {
                  getAll: () =>
                    makeRequest(() => {
                      const values = Array.from(target.values()).map((entry) =>
                        structuredClone(entry),
                      );
                      queueMicrotask(() => tx.oncomplete?.({ target: tx } as unknown as Event));
                      return values;
                    }),
                  put: (value: { report_id: string }) =>
                    makeRequest(() => {
                      target.set(value.report_id, structuredClone(value));
                      queueMicrotask(() => tx.oncomplete?.({ target: tx } as unknown as Event));
                      return value.report_id;
                    }),
                  clear: () =>
                    makeRequest(() => {
                      target.clear();
                      queueMicrotask(() => tx.oncomplete?.({ target: tx } as unknown as Event));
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

test('seed corpus spans all core SentrySearch state-machine states with immutable snapshots', () => {
  const first = createSandboxSeedReports();
  const second = createSandboxSeedReports();

  assert.ok(first.length >= 5, 'Expected at least 5 synthetic threat profiles');
  assert.notStrictEqual(first, second);
  assert.notStrictEqual(first[0], second[0]);

  const preAcceptedPass = first.find(
    (r) =>
      r.evaluation_verdict === 'pass' &&
      r.evidence_admissibility_status === 'passed' &&
      r.analyst_disposition === 'accepted' &&
      r.eligible_for_handoff,
  );
  const unreviewedPass = first.find(
    (r) =>
      r.evaluation_verdict === 'pass' &&
      r.evidence_admissibility_status === 'passed' &&
      r.analyst_disposition === 'unreviewed' &&
      r.eligible_for_judgment &&
      r.eligible_for_acceptance &&
      !r.eligible_for_handoff,
  );
  const conflictRecord = first.find(
    (r) =>
      r.evaluation_verdict === 'needs_enhancement' &&
      r.evidence_admissibility_status === 'passed' &&
      getRecordedConflictCount(r.quality_assessment) >= 1 &&
      r.eligible_for_judgment &&
      r.eligible_for_acceptance,
  );
  const blockedRecord = first.find(
    (r) =>
      r.evidence_admissibility_status === 'blocked' &&
      (r.evidence_admissibility?.blocking_findings.length ?? 0) > 0 &&
      r.eligible_for_judgment &&
      !r.eligible_for_acceptance &&
      !r.eligible_for_handoff,
  );
  const needsEvaluationRecord = first.find(
    (r) =>
      r.evaluation_status === 'failed' &&
      r.review_status === 'needs_evaluation' &&
      !r.eligible_for_judgment &&
      !r.eligible_for_acceptance &&
      !r.eligible_for_handoff,
  );
  const failedGenerationRecord = first.find(
    (r) =>
      r.status === 'failed' &&
      r.review_status === 'generation_failed' &&
      !r.eligible_for_judgment &&
      !r.eligible_for_handoff,
  );

  assert.ok(preAcceptedPass, 'Expected a pre-accepted handoff-ready pass record');
  assert.ok(unreviewedPass, 'Expected an unreviewed pass record');
  assert.ok(conflictRecord, 'Expected an advisory consistency-conflict record');
  assert.ok(blockedRecord, 'Expected an evidence-admissibility blocked record');
  assert.ok(needsEvaluationRecord, 'Expected a needs-evaluation record');
  assert.ok(failedGenerationRecord, 'Expected a failed generation record');
});

test('querySandboxReports filters by query, reviewState, evaluationGate, and sorts deterministically', () => {
  const reports = createSandboxSeedReports();

  const all = querySandboxReports(reports, defaultSandboxQuery);
  assert.equal(all.length, reports.length);

  // Actionable excludes already accepted reports
  const actionable = querySandboxReports(reports, { reviewState: 'actionable' });
  assert.ok(actionable.length > 0);
  assert.ok(actionable.every((r) => r.analyst_disposition !== 'accepted'));
  assert.ok(actionable.some((r) => r.review_status === 'needs_evaluation'));
  assert.ok(actionable.some((r) => r.review_status === 'generation_failed'));

  // Disposition filters
  const accepted = querySandboxReports(reports, { reviewState: 'accepted' });
  assert.equal(accepted.length, 1);
  assert.equal(accepted[0].analyst_disposition, 'accepted');

  // Review status filters
  const needsEval = querySandboxReports(reports, { reviewState: 'needs_evaluation' });
  assert.equal(needsEval.length, 1);
  assert.equal(needsEval[0].review_status, 'needs_evaluation');

  const genFailed = querySandboxReports(reports, { reviewState: 'generation_failed' });
  assert.equal(genFailed.length, 1);
  assert.equal(genFailed[0].review_status, 'generation_failed');

  // Evaluation gate filter
  const passedOnly = querySandboxReports(reports, { evaluationGate: 'pass' });
  assert.equal(passedOnly.length, 3);
  assert.ok(passedOnly.every((r) => r.evaluation_verdict === 'pass'));

  const enhanceOnly = querySandboxReports(reports, { evaluationGate: 'needs_enhancement' });
  assert.equal(enhanceOnly.length, 1);

  // Text query matches target, category, and threat_type
  const byTarget = querySandboxReports(reports, { query: 'sliver' });
  assert.equal(byTarget.length, 1);
  const byThreatType = querySandboxReports(reports, { query: 'ransomware' });
  assert.equal(byThreatType.length, 1);
  const byFormattedThreatType = querySandboxReports(reports, { query: 'remote access' });
  assert.equal(byFormattedThreatType.length, 1);

  // Sorting: tool_name asc/desc
  const byNameAsc = querySandboxReports(reports, { sortBy: 'tool_name', sortOrder: 'asc' });
  const byNameDesc = querySandboxReports(reports, { sortBy: 'tool_name', sortOrder: 'desc' });
  assert.equal(byNameAsc[0].id, byNameDesc[byNameDesc.length - 1].id);

  // Sorting: evaluation_verdict keeps unrecorded last in both directions
  const byVerdictDesc = querySandboxReports(reports, {
    sortBy: 'evaluation_verdict',
    sortOrder: 'desc',
  });
  assert.equal(byVerdictDesc[0].evaluation_verdict, 'pass');
  assert.equal(byVerdictDesc[byVerdictDesc.length - 1].evaluation_verdict, 'unrecorded');

  const byVerdictAsc = querySandboxReports(reports, {
    sortBy: 'evaluation_verdict',
    sortOrder: 'asc',
  });
  assert.equal(byVerdictAsc[0].evaluation_verdict, 'fail');
  assert.equal(byVerdictAsc[byVerdictAsc.length - 1].evaluation_verdict, 'unrecorded');

  // Sorting: processing_time_ms and quality_score (null-safe)
  const byTimeDesc = querySandboxReports(reports, {
    sortBy: 'processing_time_ms',
    sortOrder: 'desc',
  });
  assert.ok(byTimeDesc[0].processing_time_ms >= byTimeDesc[byTimeDesc.length - 1].processing_time_ms);

  const byQuality = querySandboxReports(reports, {
    sortBy: 'quality_score',
    sortOrder: 'desc',
  });
  assert.equal(byQuality.length, reports.length);

  // Selected report fallback resolution
  assert.equal(resolveSelectedSandboxReport(reports, byTarget, byTarget[0].id)?.id, byTarget[0].id);
  assert.equal(resolveSelectedSandboxReport(reports, [], reports[0].id)?.id, reports[0].id);
  assert.equal(resolveSelectedSandboxReport([], [], 'missing'), null);
});

test('applySandboxDisposition enforces fail-closed invariants and vintage-bound append-only history', () => {
  const reports = createSandboxSeedReports();
  const unreviewedPass = reports.find(
    (r) => r.evaluation_verdict === 'pass' && r.analyst_disposition === 'unreviewed',
  )!;
  const conflictRecord = reports.find((r) => r.evaluation_verdict === 'needs_enhancement')!;
  const blockedRecord = reports.find((r) => r.evidence_admissibility_status === 'blocked')!;
  const needsEvalRecord = reports.find((r) => r.review_status === 'needs_evaluation')!;
  const failedGenRecord = reports.find((r) => r.review_status === 'generation_failed')!;

  // Unjudgable records reject any disposition
  for (const ineligible of [needsEvalRecord, failedGenRecord]) {
    assert.throws(
      () => applySandboxDisposition(ineligible, 'rejected', 'Not usable', '2026-09-15T12:00:00.000Z'),
      (err: unknown) => err instanceof SandboxDispositionError && err.code === 'ineligible_for_judgment',
    );
  }

  // Admissibility-blocked record rejects acceptance (fail-closed)
  assert.throws(
    () => applySandboxDisposition(blockedRecord, 'accepted', 'Override attempt', '2026-09-15T12:00:00.000Z'),
    (err: unknown) => err instanceof SandboxDispositionError && err.code === 'acceptance_blocked',
  );

  // Admissibility-blocked record allows needs_revision / rejected while keeping handoff false
  const blockedRevised = applySandboxDisposition(
    blockedRecord,
    'needs_revision',
    'Remove documentation-only IP and training source.',
    '2026-09-15T12:00:00.000Z',
  );
  assert.equal(blockedRevised.analyst_disposition, 'needs_revision');
  assert.equal(blockedRevised.eligible_for_acceptance, false);
  assert.equal(blockedRevised.eligible_for_handoff, false);
  assert.equal(blockedRevised.current_disposition?.is_current, true);
  assert.equal(
    blockedRevised.disposition_history.filter((e) => e.is_current).length,
    1,
  );
  assert.ok(blockedRevised.disposition_history.length > blockedRecord.disposition_history.length);

  // Conflict record rejects acceptance without a trimmed justification note
  assert.throws(
    () => applySandboxDisposition(conflictRecord, 'accepted', '   ', '2026-09-15T12:01:00.000Z'),
    (err: unknown) => err instanceof SandboxDispositionError && err.code === 'conflict_note_required',
  );

  // Conflict record accepts WITH justification note and becomes eligible_for_handoff
  const conflictAccepted = applySandboxDisposition(
    conflictRecord,
    'accepted',
    'Timeline mismatch verified against primary incident report; safe for SOC briefing.',
    '2026-09-15T12:02:00.000Z',
  );
  assert.equal(conflictAccepted.analyst_disposition, 'accepted');
  assert.equal(conflictAccepted.eligible_for_handoff, true);
  assert.equal(conflictAccepted.current_disposition?.evaluation_attempt, conflictRecord.evaluation_attempts);

  // Append-only history marks prior current event historical
  const firstJudgment = applySandboxDisposition(
    unreviewedPass,
    'needs_revision',
    'Checking source links.',
    '2026-09-15T12:03:00.000Z',
  );
  assert.equal(firstJudgment.eligible_for_handoff, false);
  assert.equal(unreviewedPass.analyst_disposition, 'unreviewed', 'Original seed must remain unmutated');

  const secondJudgment = applySandboxDisposition(
    firstJudgment,
    'accepted',
    'All citations verified.',
    '2026-09-15T12:04:00.000Z',
  );
  assert.equal(secondJudgment.analyst_disposition, 'accepted');
  assert.equal(secondJudgment.eligible_for_handoff, true);
  assert.equal(secondJudgment.disposition_history.length, 2);
  assert.equal(secondJudgment.disposition_history[0].is_current, false);
  assert.equal(secondJudgment.disposition_history[1].is_current, true);
  assert.equal(secondJudgment.disposition_history[1].evaluation_attempt, unreviewedPass.evaluation_attempts);
});

test('exportSandboxPackage exports only handoff-eligible reports across formats and fails closed on ineligible selection', () => {
  const reports = createSandboxSeedReports();
  const baseConfig: ExportConfig = {
    format: 'json',
    include_content: true,
    include_metadata: true,
    include_tags: true,
    include_sources: true,
  };

  // Immediate export works with pre-accepted seed
  const initialJson = JSON.parse(exportSandboxPackage(reports, baseConfig)) as {
    export_metadata: { total_reports: number };
    reports: Array<{ id: string; eligible_for_handoff: boolean }>;
  };
  assert.equal(initialJson.export_metadata.total_reports, 1);
  assert.equal(initialJson.reports[0].eligible_for_handoff, true);

  // Accepting the unreviewed pass record expands the handoff package
  const unreviewedPass = reports.find(
    (r) => r.evaluation_verdict === 'pass' && r.analyst_disposition === 'unreviewed',
  )!;
  const updatedReports = reports.map((report) =>
    report.id === unreviewedPass.id
      ? applySandboxDisposition(report, 'accepted', 'Verified.', '2026-09-15T13:00:00.000Z')
      : report,
  );
  const expandedJson = JSON.parse(exportSandboxPackage(updatedReports, baseConfig)) as {
    export_metadata: { total_reports: number };
  };
  assert.equal(expandedJson.export_metadata.total_reports, 2);

  // CSV, Markdown, and XML formats all produce valid serialized payloads
  const cappedJson = JSON.parse(
    exportSandboxPackage(updatedReports, { ...baseConfig, max_reports: 1 }),
  ) as { export_metadata: { total_reports: number } };
  assert.equal(cappedJson.export_metadata.total_reports, 1, 'max_reports: 1 must cap output');
  const csv = exportSandboxPackage(updatedReports, {
    ...baseConfig,
    format: 'csv',
    include_content: false,
    max_reports: 1,
  });
  assert.match(csv, /^"id","tool_name"/);
  assert.equal(csv.trim().split('\n').length, 2, 'max_reports: 1 without multiline markdown has header + 1 row');
  const md = exportSandboxPackage(updatedReports, { ...baseConfig, format: 'markdown' });
  assert.match(md, /# SentrySearch report export/);
  const xml = exportSandboxPackage(updatedReports, {
    ...baseConfig,
    format: 'xml',
    selected_reports: [unreviewedPass.id],
  });
  assert.match(xml, /<sentrysearch-export/);
  assert.equal(SANDBOX_EXPORT_FORMATS.json.mime, 'application/json');
  assert.equal(SANDBOX_EXPORT_FORMATS.markdown.ext, 'md');

  // Explicit selection including an ineligible record throws ExportHandoffEligibilityError
  const blocked = reports.find((r) => r.evidence_admissibility_status === 'blocked')!;
  const accepted = reports.find((r) => r.eligible_for_handoff)!;
  assert.throws(
    () =>
      exportSandboxPackage(reports, {
        ...baseConfig,
        selected_reports: [accepted.id, blocked.id],
      }),
    (err: unknown) => err instanceof ExportHandoffEligibilityError && err.blockedCount === 1,
  );
});

test('IndexedDB persistence survives reloads, enforces fail-closed rehydration, and resets cleanly', async () => {
  const mockIdb = createMockIndexedDB();

  const initial = await loadSandboxReports(mockIdb.factory);
  assert.equal(initial.storageMode, 'indexeddb');
  const unreviewedPass = initial.reports.find(
    (r) => r.evaluation_verdict === 'pass' && r.analyst_disposition === 'unreviewed',
  )!;
  const blocked = initial.reports.find((r) => r.evidence_admissibility_status === 'blocked')!;

  const recorded = await recordSandboxDisposition(
    unreviewedPass.id,
    'accepted',
    'Local analyst verified every citation.',
    { nowIso: '2026-09-15T14:00:00.000Z', idbFactory: mockIdb.factory },
  );
  assert.equal(recorded.storageMode, 'indexeddb');
  assert.equal(recorded.updated.eligible_for_handoff, true);

  // Reload from IndexedDB and verify mutation persisted
  const reloaded = await loadSandboxReports(mockIdb.factory);
  const persistedRecord = reloaded.reports.find((r) => r.id === unreviewedPass.id)!;
  assert.equal(persistedRecord.analyst_disposition, 'accepted');
  assert.equal(persistedRecord.eligible_for_handoff, true);
  assert.equal(persistedRecord.current_disposition?.note, 'Local analyst verified every citation.');

  // Tamper directly with IndexedDB to attempt forcing acceptance on the blocked record
  // and on the conflict record without a justification note
  const rawStore = mockIdb.getRawStore(SANDBOX_DB_NAME, SANDBOX_STORE_NAME);
  assert.ok(rawStore);
  const conflict = initial.reports.find((r) => r.evaluation_verdict === 'needs_enhancement')!;
  rawStore.set(blocked.id, {
    report_id: blocked.id,
    analyst_disposition: 'accepted',
    current_disposition: {
      id: 'tampered',
      disposition: 'accepted',
      note: 'Forced override',
      evaluation_attempt: blocked.evaluation_attempts,
      created_at: '2026-09-15T14:05:00.000Z',
      is_current: true,
    },
    disposition_history: [],
    eligible_for_handoff: true,
    updated_at: '2026-09-15T14:05:00.000Z',
  });
  rawStore.set(conflict.id, {
    report_id: conflict.id,
    analyst_disposition: 'accepted',
    current_disposition: {
      id: 'tampered-conflict',
      disposition: 'accepted',
      note: '   ',
      evaluation_attempt: conflict.evaluation_attempts,
      created_at: '2026-09-15T14:06:00.000Z',
      is_current: true,
    },
    disposition_history: [],
    eligible_for_handoff: true,
    updated_at: '2026-09-15T14:06:00.000Z',
  });

  const rehydratedAfterTamper = await loadSandboxReports(mockIdb.factory);
  const blockedAfterTamper = rehydratedAfterTamper.reports.find((r) => r.id === blocked.id)!;
  assert.equal(blockedAfterTamper.eligible_for_acceptance, false);
  assert.equal(blockedAfterTamper.eligible_for_handoff, false);
  assert.notEqual(blockedAfterTamper.analyst_disposition, 'accepted');
  const conflictAfterTamper = rehydratedAfterTamper.reports.find((r) => r.id === conflict.id)!;
  assert.equal(conflictAfterTamper.eligible_for_handoff, false);
  assert.equal(conflictAfterTamper.analyst_disposition, 'unreviewed');

  // Unknown report ID rejects cleanly
  await assert.rejects(
    () => recordSandboxDisposition('non-existent-id', 'rejected', 'Missing', { idbFactory: mockIdb.factory }),
    (err: unknown) => err instanceof SandboxDispositionError && err.code === 'ineligible_for_judgment',
  );

  // Reset restores deterministic baseline
  const reset = await resetSandboxDispositions(mockIdb.factory);
  assert.equal(reset.storageMode, 'indexeddb');
  const afterReset = reset.reports.find((r) => r.id === unreviewedPass.id)!;
  assert.equal(afterReset.analyst_disposition, 'unreviewed');
  assert.equal(afterReset.eligible_for_handoff, false);
});

test('in-memory fallback activates gracefully when IndexedDB is unavailable or throws', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response());
  await resetSandboxDispositions(null);

  const loadedNull = await loadSandboxReports(null);
  assert.equal(loadedNull.storageMode, 'memory');

  const unreviewedPass = loadedNull.reports.find(
    (r) => r.evaluation_verdict === 'pass' && r.analyst_disposition === 'unreviewed',
  )!;

  const failingIdb = createMockIndexedDB({ failOpen: true });
  const recorded = await recordSandboxDisposition(
    unreviewedPass.id,
    'accepted',
    'Saved in memory fallback.',
    { nowIso: '2026-09-15T15:00:00.000Z', idbFactory: failingIdb.factory },
  );
  assert.equal(recorded.storageMode, 'memory');
  assert.equal(recorded.updated.eligible_for_handoff, true);

  const reloaded = await loadSandboxReports(null);
  assert.equal(fetch.mock.callCount(), 0, 'sandbox decisions must stay in this browser');
  assert.equal(reloaded.storageMode, 'memory');
  assert.equal(
    reloaded.reports.find((r) => r.id === unreviewedPass.id)?.analyst_disposition,
    'accepted',
  );

  const failingTxIdb = createMockIndexedDB({ failTransaction: true });
  const resetAfterTxError = await resetSandboxDispositions(failingTxIdb.factory);
  assert.equal(resetAfterTxError.storageMode, 'memory');

  const reset = await resetSandboxDispositions(null);
  assert.equal(reset.storageMode, 'memory');
  assert.equal(
    reset.reports.find((r) => r.id === unreviewedPass.id)?.analyst_disposition,
    'unreviewed',
  );
});

test('Navigation treats /sandbox as a public entry route without showing a session skeleton', () => {
  assert.equal(isPublicEntryRoute('/sandbox'), true);

  const html = renderToStaticMarkup(
    <PathnameContext.Provider value="/sandbox">
      <AuthContext.Provider value={makeAuthValue({ loading: true, user: null })}>
        <Navigation initialMobileMenuOpen />
      </AuthContext.Provider>
    </PathnameContext.Provider>,
  );

  assert.match(html, /href="\/auth\/signin"[^>]*>Sign in<\/a>/);
  assert.match(html, /href="\/auth\/signup"[^>]*>Sign up<\/a>/);
  assert.doesNotMatch(html, /Resolving account session/);
});

test('LocalSandboxPage server-renders public sandbox landmarks, shared report components, and export readiness', () => {
  const html = renderToStaticMarkup(<LocalSandboxPage />);

  assert.match(html, /data-surface="local-sandbox"/);
  assert.match(html, /browser-local sandbox/i);
  assert.match(html, /IndexedDB/);
  assert.match(html, /no account needed/i);
  assert.match(html, /zero network requests/i);
  assert.match(html, /Reset local sandbox/);
  assert.match(html, /href="\/sample"/);
  assert.match(html, /href="\/generate"/);
  assert.match(html, /Search by target, category, or threat type/);
  assert.match(html, /role="status"[^>]*aria-live="polite"|aria-live="polite"[^>]*role="status"/);
  assert.match(html, /data-contract="Report\.ReviewStatus\.v1"/);
  assert.match(html, /data-contract="Report\.AnalystDisposition\.v1"/);
  assert.match(html, /data-contract="Report\.SourceEvidence\.v1"/);
  assert.match(html, /data-contract="Sandbox\.LocalExport\.v1"/);
  assert.doesNotMatch(html, /Checking account access|Redirecting to sign in/);
});

test('SandboxLayout exports self-canonical metadata, valid JSON-LD, and aligns with sitemap and robots', () => {
  const canonicalUrl = 'https://sentrysearch.ricomanifesto.com/sandbox';
  const expectedTitle = 'Threat Review & Handoff Sandbox | SentrySearch';

  assert.equal(sandboxMetadata.title, expectedTitle);
  assert.equal(typeof sandboxMetadata.description, 'string');
  assert.match(sandboxMetadata.description ?? '', /IndexedDB/i);
  assert.match(sandboxMetadata.description ?? '', /comparison/i);
  assert.match(sandboxMetadata.description ?? '', /analyst dispositions/i);
  assert.match(sandboxMetadata.description ?? '', /fail-closed/i);
  assert.equal(sandboxMetadata.alternates?.canonical, canonicalUrl);

  const og = sandboxMetadata.openGraph as Record<string, unknown> | undefined;
  assert.equal(og?.type, 'website');
  assert.equal(og?.locale, 'en_US');
  assert.equal(og?.url, canonicalUrl);
  assert.equal(og?.title, expectedTitle);
  assert.equal(og?.description, sandboxMetadata.description);
  assert.equal(og?.siteName, 'SentrySearch');

  const twitter = sandboxMetadata.twitter as Record<string, unknown> | undefined;
  assert.equal(twitter?.card, 'summary_large_image');
  assert.equal(twitter?.title, expectedTitle);
  assert.equal(twitter?.description, sandboxMetadata.description);

  const layoutHtml = renderToStaticMarkup(
    <SandboxLayout>
      <div data-testid="sandbox-child">Sandbox content</div>
    </SandboxLayout>,
  );
  assert.match(layoutHtml, /data-testid="sandbox-child"/);

  const ldJsonMatches = [
    ...layoutHtml.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g),
  ];
  assert.equal(ldJsonMatches.length, 1, 'Expected exactly one JSON-LD script in SandboxLayout');
  assert.doesNotMatch(ldJsonMatches[0][1], /[<>]/, 'JSON-LD script body must escape angle brackets');
  const parsedLd = JSON.parse(ldJsonMatches[0][1]) as Record<string, unknown>;
  assert.equal(parsedLd['@context'], 'https://schema.org');
  assert.equal(parsedLd['@type'], 'SoftwareApplication');
  assert.equal(parsedLd.url, canonicalUrl);
  assert.equal(parsedLd.codeRepository, 'https://github.com/ricomanifesto/SentrySearch');
  assert.equal(parsedLd.sameAs, 'https://github.com/ricomanifesto/SentrySearch');
  assert.deepEqual(parsedLd.isPartOf, {
    '@type': 'WebApplication',
    name: 'SentrySearch',
    url: 'https://sentrysearch.ricomanifesto.com/',
    sameAs: 'https://github.com/ricomanifesto/SentrySearch',
  });
  assert.deepEqual(parsedLd.author, {
    '@type': 'Person',
    '@id': 'https://ricomanifesto.com/#michael-rico',
    name: 'Michael Rico',
    url: 'https://ricomanifesto.com/',
    sameAs: [
      'https://github.com/ricomanifesto',
      'https://www.linkedin.com/in/ricomanifesto',
      'https://x.com/ricomanifesto',
    ],
  });
  assert.deepEqual(parsedLd.publisher, {
    '@type': 'Organization',
    name: 'Rico Manifesto',
    url: 'https://ricomanifesto.com/',
  });

  const sitemapEntries = sitemap();
  assert.deepEqual(
    sitemapEntries.find((entry) => entry.url === canonicalUrl),
    {
      url: canonicalUrl,
      changeFrequency: 'monthly',
      priority: 0.8,
    },
  );

  const robotsConfig = robots();
  const rules = Array.isArray(robotsConfig.rules) ? robotsConfig.rules[0] : robotsConfig.rules;
  assert.deepEqual(rules.allow, ['/', '/sample', '/sandbox']);
});

test('sandbox hydration ignores corrupted and future-version overlays without aborting healthy siblings', async () => {
  const idb = createMockIndexedDB();
  await recordSandboxDisposition(
    'sandbox-oktos-agentic-c2',
    'accepted',
    'Primary sources confirmed.',
    { nowIso: '2026-12-27T12:00:00.000Z', idbFactory: idb.factory },
  );

  // Inject corrupted and future-version overlays into the same IndexedDB object store.
  const store = idb.getRawStore(SANDBOX_DB_NAME, SANDBOX_STORE_NAME)!;
  const healthy = store.get('sandbox-oktos-agentic-c2') as Record<string, unknown>;
  assert.equal(healthy.schemaVersion, SANDBOX_OVERLAY_SCHEMA_VERSION);

  store.set('sandbox-brute-ratel', {
    schemaVersion: 2,
    report_id: 'sandbox-brute-ratel',
    analyst_disposition: 'accepted',
    current_disposition: { id: 'd1', disposition: 'accepted', note: 'x', created_at: '2026-12-27T00:00:00Z' },
    disposition_history: [],
  });
  store.set('sandbox-sliver-c2', {
    report_id: 'sandbox-sliver-c2',
    analyst_disposition: 'force_approved',
    current_disposition: null,
    disposition_history: 'not-an-array',
  });

  const loaded = await loadSandboxReports(idb.factory);
  assert.equal(loaded.storageMode, 'indexeddb');
  const oktos = loaded.reports.find((r) => r.id === 'sandbox-oktos-agentic-c2')!;
  assert.equal(oktos.analyst_disposition, 'accepted');
  const brute = loaded.reports.find((r) => r.id === 'sandbox-brute-ratel')!;
  assert.notEqual(brute.analyst_disposition, 'accepted');
  const sliver = loaded.reports.find((r) => r.id === 'sandbox-sliver-c2')!;
  assert.notEqual(sliver.analyst_disposition, 'force_approved');
});

test('querySandboxReports satisfies order-invariance, monotonic narrowing, and disjoint gate partition', () => {
  const reports = createSandboxSeedReports();
  const reversed = [...reports].reverse();
  const rotated = [...reports.slice(2), ...reports.slice(0, 2)];

  const allState = { ...defaultSandboxQuery, reviewState: 'all' as const };
  const allIds = querySandboxReports(reports, allState).map((r) => r.id);
  assert.equal(allIds.length, reports.length);

  // 1. Order invariance under input permutations.
  for (const state of [
    allState,
    { ...allState, reviewState: 'actionable' as const },
    { ...allState, evaluationGate: 'pass' as const },
    { ...allState, query: 'c2' },
    { ...allState, sortBy: 'tool_name' as const, sortOrder: 'asc' as const },
  ]) {
    const expected = querySandboxReports(reports, state).map((r) => r.id);
    assert.deepEqual(querySandboxReports(reversed, state).map((r) => r.id), expected);
    assert.deepEqual(querySandboxReports(rotated, state).map((r) => r.id), expected);
  }

  // 2. Monotonic narrowing: adding filters or extending query always yields a subset.
  const isSubset = (narrow: string[], broad: string[]) => {
    const broadSet = new Set(broad);
    return narrow.every((id) => broadSet.has(id));
  };
  for (const reviewState of ['actionable', 'needs_attention', 'ready_for_export'] as const) {
    const byReview = querySandboxReports(reports, { ...allState, reviewState }).map((r) => r.id);
    assert.ok(isSubset(byReview, allIds));
    for (const evaluationGate of ['pass', 'needs_enhancement', 'fail', 'unrecorded'] as const) {
      const byBoth = querySandboxReports(reports, { ...allState, reviewState, evaluationGate }).map((r) => r.id);
      const byGate = querySandboxReports(reports, { ...allState, evaluationGate }).map((r) => r.id);
      assert.ok(isSubset(byBoth, byReview));
      assert.ok(isSubset(byBoth, byGate));
    }
  }
  const q1 = querySandboxReports(reports, { ...allState, query: 'r' }).map((r) => r.id);
  const q2 = querySandboxReports(reports, { ...allState, query: 'ra' }).map((r) => r.id);
  const q3 = querySandboxReports(reports, { ...allState, query: 'rat' }).map((r) => r.id);
  assert.ok(isSubset(q2, q1));
  assert.ok(isSubset(q3, q2));

  // 3. Disjoint partition across evaluation gates equals all reports.
  const partitionIds = (['pass', 'needs_enhancement', 'fail', 'unrecorded'] as const).flatMap((gate) =>
    querySandboxReports(reports, { ...allState, evaluationGate: gate }).map((r) => r.id),
  );
  assert.equal(new Set(partitionIds).size, partitionIds.length);
  assert.deepEqual([...partitionIds].sort(), [...allIds].sort());
});
