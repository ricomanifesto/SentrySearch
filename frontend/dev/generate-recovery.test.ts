import assert from 'node:assert/strict';
import test from 'node:test';
import { AxiosError, AxiosHeaders, type AxiosAdapter } from 'axios';

import {
  SentrySearchAPI,
  classifyRequestFailure,
  isAuthSessionAbortError,
} from '../src/lib/api';
import { createAuthSessionLifecycleSync } from '../src/contexts/auth-context';
import {
  UncertainSubmissionError,
  UnverifiedLegacySubmissionError,
  getGenerationErrorMessage,
} from '../src/lib/generation-errors';
import {
  PENDING_GENERATE_STORAGE_KEY,
  clearPendingGenerateSubmission,
  readPendingGenerateSubmission,
  submitGenerateReport,
  type GenerateSubmissionGateway,
  type PendingSubmissionStorage,
} from '../src/lib/generate-submission-machine';
import { LocalReportCache } from '../src/lib/local-report-cache';
import type { ReportCreateRequest } from '../src/lib/api-contracts';

function makeMemoryStorage(): PendingSubmissionStorage & { entries: Map<string, string> } {
  const entries = new Map<string, string>();
  return {
    entries,
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => {
      entries.set(key, value);
    },
    removeItem: (key: string) => {
      entries.delete(key);
    },
  };
}

function makeBlockedStorage(): PendingSubmissionStorage {
  return {
    getItem: () => {
      throw new DOMException('Blocked', 'SecurityError');
    },
    setItem: () => {
      throw new DOMException('Blocked', 'SecurityError');
    },
    removeItem: () => {
      throw new DOMException('Blocked', 'SecurityError');
    },
  };
}

function makeHttpError(status: number, detail = 'Error'): AxiosError {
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

test('generation error messages distinguish auth abort, non-auth cancel, uncertain ack, network, 409, and mixed-deployment block', () => {
  const authAbort = new AxiosError(
    'canceled',
    'ERR_CANCELED',
    {
      headers: new AxiosHeaders(),
      signal: AbortSignal.abort('signed_out'),
    },
    {},
  );
  const genericCancel = new AxiosError(
    'canceled',
    'ERR_CANCELED',
    {
      headers: new AxiosHeaders(),
    },
    {},
  );
  const networkDrop = new AxiosError(
    'Network Error',
    'ERR_NETWORK',
    {
      headers: new AxiosHeaders(),
    },
    {},
  );
  const conflict = makeHttpError(409, 'Payload mismatch');
  const legacyBlock = new UnverifiedLegacySubmissionError();
  const uncertainAck = new UncertainSubmissionError('ERR_NETWORK');

  assert.equal(isAuthSessionAbortError(authAbort), true);
  assert.equal(classifyRequestFailure(authAbort), 'auth_session_changed');
  assert.equal(isAuthSessionAbortError(genericCancel), false);
  assert.equal(classifyRequestFailure(genericCancel), 'canceled');
  assert.equal(classifyRequestFailure(networkDrop), 'network');

  assert.match(getGenerationErrorMessage(authAbort), /session changed/i);
  assert.match(getGenerationErrorMessage(genericCancel), /interrupted/i);
  assert.doesNotMatch(getGenerationErrorMessage(genericCancel), /could not reach/i);
  assert.match(getGenerationErrorMessage(networkDrop), /could not reach the research service/i);
  assert.match(getGenerationErrorMessage(conflict), /different target or seed/i);
  assert.match(getGenerationErrorMessage(legacyBlock), /check saved reports/i);

  // Uncertain ack must NOT repeat "could not reach" or "try again" as primary advice
  const uncertainMsg = getGenerationErrorMessage(uncertainAck);
  assert.match(uncertainMsg, /check saved reports/i);
  assert.match(uncertainMsg, /ERR_NETWORK/);
  assert.doesNotMatch(uncertainMsg, /could not reach/i);
  assert.doesNotMatch(uncertainMsg, /try again/i);
});

test('SentrySearchAPI uses distinct keyed POST path, rotates signal on null->user reads, and emits content-free diagnostic warn', async (t) => {
  const replica = new LocalReportCache({ idbFactory: null });
  const requestedUrls: string[] = [];
  let blockGet: PromiseWithResolvers<void> | null = null;
  let postError: AxiosError | null = null;

  const adapter: AxiosAdapter = async (config) => {
    const url = config.url ?? '';
    const method = (config.method ?? 'get').toLowerCase();
    requestedUrls.push(`${method.toUpperCase()} ${url}`);

    if (method === 'get' && url.startsWith('/api/reports/rep-1')) {
      if (blockGet) {
        const current = blockGet;
        await new Promise<void>((resolve, reject) => {
          const onAbort = () => reject(new AxiosError('canceled', 'ERR_CANCELED', config, {}));
          if (config.signal?.aborted) {
            onAbort();
            return;
          }
          config.signal?.addEventListener?.('abort', onAbort, { once: true });
          current.promise.then(() => {
            config.signal?.removeEventListener?.('abort', onAbort);
            resolve();
          });
        });
      }
      return { data: { id: 'rep-1' }, status: 200, statusText: 'OK', headers: {}, config };
    }

    if (method === 'post' && url.startsWith('/api/reports')) {
      if (postError) {
        throw postError;
      }
      return {
        data: { report_id: 'rep-100', status: 'generating', message: 'Generating' },
        status: 200,
        statusText: 'OK',
        headers: { 'idempotency-replayed': 'false', 'x-idempotency-supported': '1' },
        config,
      };
    }

    throw new Error(`Unexpected request ${method} ${url}`);
  };

  const warnings: unknown[][] = [];
  t.mock.method(console, 'warn', (...args: unknown[]) => {
    warnings.push(args);
  });

  const apiClient = new SentrySearchAPI({ adapter, replica });

  // Original null -> userId signal rotation MUST stay intact to prevent read-cache leaks
  blockGet = Promise.withResolvers<void>();
  const unauthedRead = apiClient.getReport('rep-1', true);
  apiClient.setActiveUserId('user-a');
  await assert.rejects(unauthedRead, (err: unknown) => {
    assert.equal(isAuthSessionAbortError(err), true);
    return true;
  });
  blockGet.resolve();
  blockGet = null;

  // Keyed createReport posts to distinct /api/reports/idempotency/{key} path
  const created = await apiClient.createReport(
    { tool_name: 'Fictional ERP', analysis_type: 'comprehensive' },
    { idempotencyKey: 'submit-keyed-path-00000001' },
  );
  assert.equal(created.report_id, 'rep-100');
  assert.ok(requestedUrls.includes('POST /api/reports/idempotency/submit-keyed-path-00000001'));

  // Unkeyed createReport still posts to /api/reports
  await apiClient.createReport({ tool_name: 'Fictional ERP', analysis_type: 'comprehensive' });
  assert.ok(requestedUrls.includes('POST /api/reports'));

  // Ambiguous network failure emits ONE content-free console.warn (no user/target/key/headers/body)
  postError = new AxiosError('Network Error', 'ERR_NETWORK', { headers: new AxiosHeaders() }, {});
  await assert.rejects(
    apiClient.createReport(
      { tool_name: 'SecretTargetName', analysis_type: 'comprehensive' },
      { idempotencyKey: 'secret-key-0000000000000001' },
    ),
    /Network Error/,
  );
  assert.equal(warnings.length, 1);
  const serialized = JSON.stringify(warnings[0]);
  assert.match(serialized, /ERR_NETWORK/);
  assert.match(serialized, /elapsedMs/);
  assert.doesNotMatch(serialized, /SecretTargetName|secret-key|user-a|Bearer/i);
});

test('found lookup succeeds immediately with exactly ONE POST total (never calls create again)', async () => {
  const storage = makeMemoryStorage();
  const request: ReportCreateRequest = {
    tool_name: 'Fictional ERP',
    analysis_type: 'comprehensive',
    seed_context: [
      {
        source_app: 'sentrydigest',
        url: 'https://private.example.org/advisories/fictional-1',
        title: 'Private Advisory',
      },
    ],
  };
  let postCount = 0;
  let lookupCount = 0;

  const gateway: GenerateSubmissionGateway = {
    getActiveUserId: () => 'user-a',
    createReport: async () => {
      postCount += 1;
      throw new AxiosError('Network Error', 'ERR_NETWORK', { headers: new AxiosHeaders() }, {});
    },
    lookupReportSubmission: async (key: string) => {
      lookupCount += 1;
      assert.equal(key, 'key-found-one-post-0000001');
      return {
        supported: true,
        found: true,
        report_id: 'rep-saved-1',
        status: 'generating',
      };
    },
  };

  const result = await submitGenerateReport({
    userId: 'user-a',
    request,
    apiClient: gateway,
    storage,
    generateKey: () => 'key-found-one-post-0000001',
  });

  assert.equal(result.report_id, 'rep-saved-1');
  assert.equal(result.idempotency_replayed, true);
  assert.equal(postCount, 1);
  assert.equal(lookupCount, 1);
  assert.equal(readPendingGenerateSubmission('user-a', storage), null);
});

test('pending storage stores SHA-256 digest only (no plaintext target/URLs/seeds), supports in-memory fallback, and blocks async account rebinding', async () => {
  const storage = makeMemoryStorage();
  const sensitiveRequest: ReportCreateRequest = {
    tool_name: 'ConfidentialERP',
    analysis_type: 'comprehensive',
    seed_context: [
      {
        source_app: 'sentryinsight',
        url: 'https://secret-seed.example.org/case/999',
        title: 'Internal Case 999',
      },
    ],
  };

  let activeUser: string | null = 'user-a';
  const offlineGateway: GenerateSubmissionGateway = {
    getActiveUserId: () => activeUser,
    createReport: async () => {
      throw new AxiosError('timeout', 'ECONNABORTED', { headers: new AxiosHeaders() }, {});
    },
    lookupReportSubmission: async () => {
      throw new AxiosError('Network Error', 'ERR_NETWORK', { headers: new AxiosHeaders() }, {});
    },
  };

  // Uncertain ack throws UncertainSubmissionError and stores SHA-256 hash only
  await assert.rejects(
    submitGenerateReport({
      userId: 'user-a',
      request: sensitiveRequest,
      apiClient: offlineGateway,
      storage,
      generateKey: () => 'key-digest-only-0000000001',
    }),
    UncertainSubmissionError,
  );
  const rawStored = storage.entries.get(PENDING_GENERATE_STORAGE_KEY) ?? '';
  assert.ok(rawStored.length > 0);
  assert.doesNotMatch(rawStored, /ConfidentialERP|secret-seed|Internal Case 999/);
  const parsed = readPendingGenerateSubmission('user-a', storage);
  assert.ok(parsed);
  assert.match(parsed.payloadHash, /^[0-9a-f]{64}$/);
  clearPendingGenerateSubmission(storage);

  // Blocked sessionStorage falls back cleanly to in-memory store and still recovers on retry
  const blocked = makeBlockedStorage();
  let blockedAttempt = 0;
  let blockedPostCount = 0;
  const fallbackGateway: GenerateSubmissionGateway = {
    getActiveUserId: () => 'user-a',
    createReport: async () => {
      blockedPostCount += 1;
      throw new AxiosError('timeout', 'ECONNABORTED', { headers: new AxiosHeaders() }, {});
    },
    lookupReportSubmission: async (key: string) => {
      blockedAttempt += 1;
      if (blockedAttempt === 1) {
        throw new AxiosError('Network Error', 'ERR_NETWORK', { headers: new AxiosHeaders() }, {});
      }
      assert.equal(key, 'key-mem-fallback-000000001');
      return { supported: true, found: true, report_id: 'rep-mem-1', status: 'completed' };
    },
  };
  await assert.rejects(
    submitGenerateReport({
      userId: 'user-a',
      request: sensitiveRequest,
      apiClient: fallbackGateway,
      storage: blocked,
      generateKey: () => 'key-mem-fallback-000000001',
    }),
    UncertainSubmissionError,
  );
  assert.equal(readPendingGenerateSubmission('user-a', blocked)?.idempotencyKey, 'key-mem-fallback-000000001');
  const recoveredFromMem = await submitGenerateReport({
    userId: 'user-a',
    request: sensitiveRequest,
    apiClient: fallbackGateway,
    storage: blocked,
    generateKey: () => 'key-mem-fallback-should-not-use',
  });
  assert.equal(recoveredFromMem.report_id, 'rep-mem-1');
  assert.equal(blockedPostCount, 1);
  assert.equal(readPendingGenerateSubmission('user-a', blocked), null);

  // Async account switch during in-flight submit must NEVER leave user-a pending or leak to user-b
  const switchGate = Promise.withResolvers<void>();
  activeUser = 'user-a';
  const switchingGateway: GenerateSubmissionGateway = {
    getActiveUserId: () => activeUser,
    createReport: async () => {
      await switchGate.promise;
      throw new AxiosError('Network Error', 'ERR_NETWORK', { headers: new AxiosHeaders() }, {});
    },
    lookupReportSubmission: async () => {
      throw new Error('must not look up after account switch');
    },
  };
  const inflightA = submitGenerateReport({
    userId: 'user-a',
    request: sensitiveRequest,
    apiClient: switchingGateway,
    storage,
    generateKey: () => 'key-async-switch-000000001',
  });
  // Switch to user-b while user-a's POST is in flight
  const lifecycle = createAuthSessionLifecycleSync({
    apiClient: new SentrySearchAPI({ replica: new LocalReportCache({ idbFactory: null }) }),
    replica: new LocalReportCache({ idbFactory: null }),
  });
  await lifecycle.handleUserChange('user-a');
  activeUser = 'user-b';
  await lifecycle.handleUserChange('user-b');
  switchGate.resolve();

  await assert.rejects(inflightA, (err: unknown) => {
    assert.equal(isAuthSessionAbortError(err), true);
    return true;
  });
  assert.equal(readPendingGenerateSubmission('user-a', storage), null);
  assert.equal(readPendingGenerateSubmission('user-b', storage), null);
});

test('mixed-version old backend refusing distinct keyed POST with 404 blocks silent unkeyed write', async () => {
  const storage = makeMemoryStorage();
  const request: ReportCreateRequest = {
    tool_name: 'Fictional ERP',
    analysis_type: 'comprehensive',
  };
  let postCount = 0;

  const oldBackendGateway: GenerateSubmissionGateway = {
    getActiveUserId: () => 'user-a',
    createReport: async () => {
      postCount += 1;
      throw makeHttpError(404, 'Not Found');
    },
    lookupReportSubmission: async () => ({
      supported: false,
      found: false,
      report_id: null,
      status: null,
    }),
  };

  await assert.rejects(
    submitGenerateReport({
      userId: 'user-a',
      request,
      apiClient: oldBackendGateway,
      storage,
      generateKey: () => 'key-old-backend-0000000001',
    }),
    UnverifiedLegacySubmissionError,
  );
  assert.equal(postCount, 1);
  assert.equal(readPendingGenerateSubmission('user-a', storage), null);
});

test('submitGenerateReport fails safely without posting when no account is bound', async () => {
  const storage = makeMemoryStorage();
  let postCount = 0;
  let lookupCount = 0;

  const unboundGateway: GenerateSubmissionGateway = {
    getActiveUserId: () => null,
    createReport: async () => {
      postCount += 1;
      return { report_id: 'should-not-run', status: 'generating', message: 'unexpected' };
    },
    lookupReportSubmission: async () => {
      lookupCount += 1;
      return { supported: true, found: false, report_id: null, status: null };
    },
  };

  await assert.rejects(
    submitGenerateReport({
      userId: null,
      request: { tool_name: 'Fictional ERP', analysis_type: 'comprehensive' },
      apiClient: unboundGateway,
      storage,
    }),
    (err: unknown) => {
      assert.equal(isAuthSessionAbortError(err), true);
      return true;
    },
  );
  assert.equal(postCount, 0);
  assert.equal(lookupCount, 0);
});

test('uncertain submissions recover only when research method and depth both match', async () => {
  const storage = makeMemoryStorage();
  const hashes: string[] = [];
  const apiClient: GenerateSubmissionGateway = {
    createReport: async () => { throw new AxiosError('timeout', 'ECONNABORTED', { headers: new AxiosHeaders() }, {}); },
    lookupReportSubmission: async () => ({ supported: true, found: false, report_id: null, status: null }),
  };
  for (const choice of [{}, {methodology: 'dfir'}, {methodology: 'dfir', depth: 'deep'}] as const) {
    await assert.rejects(submitGenerateReport({
      userId: 'user-a',
      request: { tool_name: 'Atlas', analysis_type: 'comprehensive', ...choice },
      apiClient,
      storage,
      generateKey: () => 'key-research-options-0000000' + hashes.length,
    }), UncertainSubmissionError);
    hashes.push(readPendingGenerateSubmission('user-a', storage)!.payloadHash);
  }
  clearPendingGenerateSubmission(storage);
  assert.equal(new Set(hashes).size, 3);
});
