/**
 * User-scoped browser-local IndexedDB read replica for completed SentrySearch
 * report details, with bounded retention, deterministic vintage reconciliation,
 * and automatic in-memory fallback.
 */

import type { Report, ReportDetail } from './api-contracts';
import {
  readIndexedDbStore,
  resolveIndexedDbFactory,
  writeIndexedDbStore,
  type IndexedDbStoreConfig,
} from './indexeddb-store';

export const REPORT_REPLICA_DB_NAME = 'sentrysearch_report_replica_v1';
export const REPORT_REPLICA_STORE_NAME = 'reports';
export const DEFAULT_REPORT_REPLICA_MAX_AGE_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_REPORT_REPLICA_MAX_ENTRIES = 200;

const REPLICA_STORE_CONFIG: IndexedDbStoreConfig = {
  dbName: REPORT_REPLICA_DB_NAME,
  storeName: REPORT_REPLICA_STORE_NAME,
  version: 1,
  keyPath: 'key',
};

export interface LocalReportCacheEntry {
  key: string;
  userId: string;
  reportId: string;
  cachedAt: number;
  includeContent: boolean;
  vintage: string;
  summaryVintage: string;
  report: ReportDetail;
}

export interface LocalReportCacheOptions {
  idbFactory?: IDBFactory | null;
  maxAgeMs?: number;
  maxEntries?: number;
  now?: () => number;
}

function normalizeUserId(userId: string | null | undefined): string | null {
  if (typeof userId !== 'string') {
    return null;
  }
  const trimmed = userId.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function buildEntryKey(userId: string, reportId: string): string {
  return `${userId}:${reportId}`;
}

function matchesIdentity(entry: LocalReportCacheEntry, userId: string, reportId: string): boolean {
  return entry.key === buildEntryKey(userId, reportId)
    && entry.userId === userId
    && entry.reportId === reportId
    && entry.report?.id === reportId
    && entry.report.status === 'completed';
}

function normalizeVintageStatus(status: Report['status']): string {
  return status ?? 'completed';
}

function normalizeVintageVerdict(
  report: Pick<Report, 'evaluation_verdict' | 'quality_score'>,
): string {
  if (report.evaluation_verdict) {
    return report.evaluation_verdict;
  }
  return report.quality_score != null ? 'legacy_likert' : 'unrecorded';
}

export function buildSummaryVintageStamp(summary: Report): string {
  return JSON.stringify([
    normalizeVintageStatus(summary.status),
    summary.evaluation_attempts ?? 0,
    summary.evaluation_status ?? 'unrecorded',
    normalizeVintageVerdict(summary),
    summary.review_status ?? 'needs_evaluation',
    summary.analyst_disposition ?? 'unreviewed',
    summary.eligible_for_handoff === true,
  ]);
}

export function buildReportVintageStamp(report: ReportDetail): string {
  return JSON.stringify([
    normalizeVintageStatus(report.status),
    report.evaluation_attempts ?? 0,
    report.evaluation_status ?? 'unrecorded',
    normalizeVintageVerdict(report),
    report.review_status ?? 'needs_evaluation',
    report.analyst_disposition ?? 'unreviewed',
    report.current_disposition?.id ?? null,
    report.eligible_for_handoff === true,
  ]);
}

export function matchesSummaryVintage(
  entry: Pick<LocalReportCacheEntry, 'report' | 'summaryVintage'>,
  summary: Report,
): boolean {
  const actual = entry.summaryVintage || buildSummaryVintageStamp(entry.report);
  return actual === buildSummaryVintageStamp(summary);
}

export class LocalReportCache {
  private readonly memory = new Map<string, LocalReportCacheEntry>();
  private readonly idbFactory: IDBFactory | null | undefined;
  private readonly maxAgeMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private generation = 0;
  private pendingClear: Promise<void> | null = null;

  constructor(options: LocalReportCacheOptions = {}) {
    this.idbFactory = options.idbFactory;
    this.maxAgeMs = Math.max(1, options.maxAgeMs ?? DEFAULT_REPORT_REPLICA_MAX_AGE_MS);
    this.maxEntries = Math.max(1, Math.trunc(options.maxEntries ?? DEFAULT_REPORT_REPLICA_MAX_ENTRIES));
    this.now = options.now ?? (() => Date.now());
  }

  private async awaitPendingClear(): Promise<void> {
    if (this.pendingClear) {
      await this.pendingClear;
    }
  }

  private isExpired(entry: Pick<LocalReportCacheEntry, 'cachedAt'>, nowMs: number): boolean {
    return nowMs - entry.cachedAt >= this.maxAgeMs;
  }

  private async readAllFromIdb(factory: IDBFactory): Promise<LocalReportCacheEntry[] | null> {
    try {
      const records = await readIndexedDbStore<LocalReportCacheEntry[]>(
        factory,
        REPLICA_STORE_CONFIG,
        'readAll',
        (store) => store.getAll(),
      );
      return Array.isArray(records) ? records : [];
    } catch {
      return null;
    }
  }

  private async readOneFromIdb(
    factory: IDBFactory,
    key: string,
  ): Promise<LocalReportCacheEntry | undefined | null> {
    try {
      return await readIndexedDbStore<LocalReportCacheEntry | undefined>(
        factory,
        REPLICA_STORE_CONFIG,
        'read',
        (store) => store.get(key),
      );
    } catch {
      return null;
    }
  }

  private async deleteKeysFromIdb(factory: IDBFactory, keys: readonly string[]): Promise<void> {
    if (keys.length === 0) {
      return;
    }
    try {
      await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'delete', (store) => {
        for (const key of keys) {
          store.delete(key);
        }
      });
    } catch {
      // In-memory state is already updated; ignore IndexedDB cleanup failures.
    }
  }

  private trimMapToBounds(
    entries: Map<string, LocalReportCacheEntry>,
    nowMs: number,
  ): string[] {
    const removedKeys: string[] = [];

    for (const [key, entry] of entries) {
      if (this.isExpired(entry, nowMs)) {
        entries.delete(key);
        removedKeys.push(key);
      }
    }

    if (entries.size > this.maxEntries) {
      const oldestFirst = Array.from(entries.values()).sort(
        (left, right) => left.cachedAt - right.cachedAt || left.key.localeCompare(right.key),
      );
      const excessCount = entries.size - this.maxEntries;
      for (let idx = 0; idx < excessCount; idx += 1) {
        const victim = oldestFirst[idx];
        entries.delete(victim.key);
        removedKeys.push(victim.key);
      }
    }

    return removedKeys;
  }

  async getEntry(
    userId: string | null | undefined,
    reportId: string,
  ): Promise<LocalReportCacheEntry | null> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId || !reportId) {
      return null;
    }

    const generation = this.generation;
    await this.awaitPendingClear();
    const key = buildEntryKey(normalizedUserId, reportId);
    const factory = resolveIndexedDbFactory(this.idbFactory);
    let entry = this.memory.get(key);

    if (!entry && factory) {
      entry = await this.readOneFromIdb(factory, key) ?? undefined;
    }

    if (generation !== this.generation || !entry || !matchesIdentity(entry, normalizedUserId, reportId)) {
      return null;
    }

    if (this.isExpired(entry, this.now())) {
      this.memory.delete(key);
      if (factory) {
        await this.deleteKeysFromIdb(factory, [key]);
      }
      return null;
    }

    this.memory.set(key, entry);
    return structuredClone(entry);
  }

  async get(
    userId: string | null | undefined,
    reportId: string,
    options: { includeContent?: boolean } = {},
  ): Promise<ReportDetail | null> {
    const entry = await this.getEntry(userId, reportId);
    if (!entry) {
      return null;
    }
    if (options.includeContent && !entry.includeContent) {
      return null;
    }
    return entry.report;
  }

  async put(
    userId: string | null | undefined,
    report: ReportDetail,
    includeContent: boolean,
  ): Promise<boolean> {
    const written = await this.putMany(userId, [report], includeContent);
    return written > 0;
  }

  async putMany(
    userId: string | null | undefined,
    reports: readonly ReportDetail[],
    includeContent: boolean,
  ): Promise<number> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId || reports.length === 0) {
      return 0;
    }

    const generation = this.generation;
    await this.awaitPendingClear();
    if (generation !== this.generation) return 0;
    const nowMs = this.now();
    const incoming: LocalReportCacheEntry[] = [];

    for (const report of reports) {
      if (report.status !== 'completed' || !report.id) {
        continue;
      }
      const cloned = structuredClone(report);
      incoming.push({
        key: buildEntryKey(normalizedUserId, cloned.id),
        userId: normalizedUserId,
        reportId: cloned.id,
        cachedAt: nowMs,
        includeContent: Boolean(includeContent),
        vintage: buildReportVintageStamp(cloned),
        summaryVintage: buildSummaryVintageStamp(cloned),
        report: cloned,
      });
    }

    if (incoming.length === 0) {
      return 0;
    }

    for (const entry of incoming) {
      this.memory.set(entry.key, entry);
    }
    this.trimMapToBounds(this.memory, nowMs);

    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (factory) {
      const persisted = await this.readAllFromIdb(factory);
      if (generation !== this.generation) return 0;
      if (persisted !== null) {
        const merged = new Map<string, LocalReportCacheEntry>();
        for (const existing of persisted) {
          merged.set(existing.key, existing);
        }
        const incomingKeys = new Set<string>();
        for (const entry of incoming) {
          merged.set(entry.key, entry);
          incomingKeys.add(entry.key);
        }

        const removedKeys = this.trimMapToBounds(merged, nowMs);
        const survivingIncoming = Array.from(incomingKeys)
          .map((key) => merged.get(key))
          .filter((entry): entry is LocalReportCacheEntry => entry !== undefined);

        if (survivingIncoming.length > 0 || removedKeys.length > 0) {
          try {
            await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'putMany', (store) => {
              if (generation !== this.generation) return;
              for (const entry of survivingIncoming) {
                store.put(entry);
              }
              for (const key of removedKeys) {
                store.delete(key);
              }
            });
          } catch {
            // Memory cache already holds bounded entries; fallback silently.
          }
        }
      }
    }

    return incoming.length;
  }

  async evict(userId: string | null | undefined, reportId: string): Promise<void> {
    await this.evictMany(userId, [reportId]);
  }

  async evictMany(
    userId: string | null | undefined,
    reportIds: readonly string[],
  ): Promise<void> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId || reportIds.length === 0) {
      return;
    }

    await this.awaitPendingClear();
    const keys = reportIds
      .filter((reportId) => reportId.length > 0)
      .map((reportId) => buildEntryKey(normalizedUserId, reportId));
    if (keys.length === 0) {
      return;
    }

    for (const key of keys) {
      this.memory.delete(key);
    }

    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (factory) {
      await this.deleteKeysFromIdb(factory, keys);
    }
  }

  async reconcileWithSummaries(
    userId: string | null | undefined,
    summaries: readonly Report[],
  ): Promise<number> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId || summaries.length === 0) {
      return 0;
    }

    await this.awaitPendingClear();
    const nowMs = this.now();
    const summaryByKey = new Map<string, Report>();
    for (const summary of summaries) {
      if (summary.id) {
        summaryByKey.set(buildEntryKey(normalizedUserId, summary.id), summary);
      }
    }

    const staleKeys = new Set<string>();

    for (const [key, summary] of summaryByKey) {
      const memEntry = this.memory.get(key);
      if (memEntry && (this.isExpired(memEntry, nowMs) || !matchesSummaryVintage(memEntry, summary))) {
        this.memory.delete(key);
        staleKeys.add(key);
      }
    }

    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (factory) {
      const stored = await this.readAllFromIdb(factory);
      if (stored) {
        for (const entry of stored) {
          const summary = summaryByKey.get(entry.key);
          if (!summary) {
            continue;
          }
          if (this.isExpired(entry, nowMs) || !matchesSummaryVintage(entry, summary)) {
            this.memory.delete(entry.key);
            staleKeys.add(entry.key);
          }
        }
      }
      if (staleKeys.size > 0) {
        await this.deleteKeysFromIdb(factory, Array.from(staleKeys));
      }
    }

    return staleKeys.size;
  }

  async resolveMatchingSummaries(
    userId: string | null | undefined,
    summaries: readonly Report[],
    options: { includeContent: boolean },
  ): Promise<{ hits: Map<string, ReportDetail>; misses: Report[] }> {
    const generation = this.generation;
    const hits = new Map<string, ReportDetail>();
    const misses: Report[] = [];
    const normalizedUserId = normalizeUserId(userId);

    if (!normalizedUserId || summaries.length === 0) {
      return { hits, misses: [...summaries] };
    }

    await this.awaitPendingClear();
    const nowMs = this.now();
    const factory = resolveIndexedDbFactory(this.idbFactory);

    const needsIdbLookup = summaries.some(
      (summary) => !this.memory.has(buildEntryKey(normalizedUserId, summary.id)),
    );
    const idbByKey = new Map<string, LocalReportCacheEntry>();
    if (factory && needsIdbLookup) {
      const stored = await this.readAllFromIdb(factory);
      if (stored) {
        for (const entry of stored) {
          if (entry.userId === normalizedUserId) {
            idbByKey.set(entry.key, entry);
          }
        }
      }
    }

    if (generation !== this.generation) return { hits, misses: [...summaries] };
    const staleKeys: string[] = [];

    for (const summary of summaries) {
      const key = buildEntryKey(normalizedUserId, summary.id);
      const entry = this.memory.get(key) ?? idbByKey.get(key);

      if (!entry || !matchesIdentity(entry, normalizedUserId, summary.id)) {
        misses.push(summary);
        continue;
      }

      if (this.isExpired(entry, nowMs) || !matchesSummaryVintage(entry, summary)) {
        this.memory.delete(key);
        staleKeys.push(key);
        misses.push(summary);
        continue;
      }

      this.memory.set(key, entry);
      if (options.includeContent && !entry.includeContent) {
        misses.push(summary);
        continue;
      }

      hits.set(summary.id, structuredClone(entry.report));
    }

    if (factory && staleKeys.length > 0) {
      await this.deleteKeysFromIdb(factory, staleKeys);
    }

    return { hits, misses };
  }

  async clearUser(userId: string | null | undefined): Promise<void> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId) {
      return;
    }

    await this.awaitPendingClear();
    for (const [key, entry] of this.memory) {
      if (entry.userId === normalizedUserId) {
        this.memory.delete(key);
      }
    }

    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (!factory) {
      return;
    }

    const stored = await this.readAllFromIdb(factory);
    if (!stored) {
      return;
    }
    const keysToDelete = stored
      .filter((entry) => entry.userId === normalizedUserId)
      .map((entry) => entry.key);
    await this.deleteKeysFromIdb(factory, keysToDelete);
  }

  async clearAll(): Promise<void> {
    this.generation += 1;
    this.memory.clear();
    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (!factory) {
      return;
    }

    const clearOp = (async () => {
      try {
        await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'clear', (store) => {
          store.clear();
        });
      } catch {
        // Memory is already cleared; ignore IndexedDB clear failures.
      }
    })();

    this.pendingClear = clearOp;
    try {
      await clearOp;
    } finally {
      if (this.pendingClear === clearOp) {
        this.pendingClear = null;
      }
    }
  }
}

export const localReportCache = new LocalReportCache();
