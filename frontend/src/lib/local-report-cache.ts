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
export const LOCAL_REPORT_CACHE_SCHEMA_VERSION = 1 as const;
export const DEFAULT_REPORT_REPLICA_MAX_AGE_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_REPORT_REPLICA_MAX_ENTRIES = 200;

const REPLICA_STORE_CONFIG: IndexedDbStoreConfig = {
  dbName: REPORT_REPLICA_DB_NAME,
  storeName: REPORT_REPLICA_STORE_NAME,
  version: 1,
  keyPath: 'key',
};

export interface LocalReportCacheEntry {
  schemaVersion?: number;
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

function hasSupportedSchemaVersion(entry: Pick<LocalReportCacheEntry, 'schemaVersion'>): boolean {
  return entry.schemaVersion === undefined || entry.schemaVersion === LOCAL_REPORT_CACHE_SCHEMA_VERSION;
}

function matchesIdentity(entry: LocalReportCacheEntry, userId: string, reportId: string): boolean {
  return hasSupportedSchemaVersion(entry)
    && typeof entry.cachedAt === 'number'
    && Number.isFinite(entry.cachedAt)
    && typeof entry.includeContent === 'boolean'
    && entry.key === buildEntryKey(userId, reportId)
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
  private writeEpoch = 0;
  private readonly keyEpoch = new Map<string, number>();
  private readonly deletedAtEpoch = new Map<string, number>();
  private readonly inFlightPuts = new Map<
    string,
    { generation: number; key: string; epoch: number; entry: LocalReportCacheEntry }
  >();
  private readonly userEpoch = new Map<string, number>();
  private pendingClear: Promise<void> | null = null;
  private readonly pendingUserClear = new Map<string, Promise<void>>();

  constructor(options: LocalReportCacheOptions = {}) {
    this.idbFactory = options.idbFactory;
    this.maxAgeMs = Math.max(1, options.maxAgeMs ?? DEFAULT_REPORT_REPLICA_MAX_AGE_MS);
    this.maxEntries = Math.max(1, Math.trunc(options.maxEntries ?? DEFAULT_REPORT_REPLICA_MAX_ENTRIES));
    this.now = options.now ?? (() => Date.now());
  }

  private bumpKey(key: string): number {
    this.writeEpoch += 1;
    this.keyEpoch.set(key, this.writeEpoch);
    return this.writeEpoch;
  }

  private markKeyDeleted(key: string): number {
    const epoch = this.bumpKey(key);
    this.memory.delete(key);
    this.deletedAtEpoch.set(key, epoch);
    return epoch;
  }

  private isKeyTombstoned(key: string): boolean {
    const deletedEpoch = this.deletedAtEpoch.get(key);
    return deletedEpoch !== undefined && (this.keyEpoch.get(key) ?? 0) === deletedEpoch;
  }

  private inFlightPutToken(generation: number, key: string, epoch: number): string {
    return `${generation}:${key}:${epoch}`;
  }

  private isKeyPutInFlight(
    generation: number,
    key: string,
    epoch = this.keyEpoch.get(key) ?? 0,
  ): boolean {
    return epoch > 0 && this.inFlightPuts.has(this.inFlightPutToken(generation, key, epoch));
  }

  private hydrateEntryIntoMemory(
    generation: number,
    key: string,
    entry: LocalReportCacheEntry,
    nowMs: number,
  ): void {
    for (const [memKey, memEntry] of this.memory) {
      if (!hasSupportedSchemaVersion(memEntry) || this.isExpired(memEntry, nowMs)) {
        this.memory.delete(memKey);
      }
    }
    if (this.memory.has(key) || this.memory.size < this.maxEntries) {
      this.memory.set(key, entry);
      return;
    }

    let victim: LocalReportCacheEntry | null = null;
    for (const memEntry of this.memory.values()) {
      if (this.isKeyPutInFlight(generation, memEntry.key)) {
        continue;
      }
      if (
        victim === null
        || memEntry.cachedAt < victim.cachedAt
        || (memEntry.cachedAt === victim.cachedAt && memEntry.key.localeCompare(victim.key) < 0)
      ) {
        victim = memEntry;
      }
    }
    if (
      victim === null
      || entry.cachedAt < victim.cachedAt
      || (entry.cachedAt === victim.cachedAt && entry.key.localeCompare(victim.key) < 0)
    ) {
      return;
    }
    this.memory.delete(victim.key);
    this.memory.set(key, entry);
  }

  private isEntryValidForSummary(
    entry: LocalReportCacheEntry,
    userId: string,
    summary: Report,
    nowMs: number,
  ): boolean {
    return matchesIdentity(entry, userId, summary.id)
      && !this.isExpired(entry, nowMs)
      && matchesSummaryVintage(entry, summary);
  }

  private bumpUser(userId: string): number {
    this.writeEpoch += 1;
    this.userEpoch.set(userId, this.writeEpoch);
    return this.writeEpoch;
  }

  private async awaitPendingClear(userId?: string): Promise<void> {
    while (true) {
      const globalClear = this.pendingClear;
      const scopedClear = userId ? this.pendingUserClear.get(userId) ?? null : null;
      if (!globalClear && !scopedClear) {
        return;
      }
      if (globalClear) {
        await globalClear;
      }
      if (scopedClear) {
        await scopedClear;
      }
    }
  }

  private isExpired(entry: Pick<LocalReportCacheEntry, 'cachedAt'>, nowMs: number): boolean {
    return typeof entry.cachedAt !== 'number'
      || !Number.isFinite(entry.cachedAt)
      || nowMs - entry.cachedAt >= this.maxAgeMs;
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

  private async deleteKeysFromIdb(
    factory: IDBFactory,
    keys: readonly string[],
    fence?: {
      generation: number;
      userId?: string;
      expectedUserEpoch?: number;
      expectedKeyEpochs?: ReadonlyMap<string, number>;
      maxKeyEpoch?: number;
    },
  ): Promise<boolean> {
    if (keys.length === 0) {
      return true;
    }
    try {
      await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'delete', (store) => {
        if (fence) {
          if (fence.generation !== this.generation) {
            return;
          }
          if (
            fence.userId !== undefined
            && fence.expectedUserEpoch !== undefined
            && (this.userEpoch.get(fence.userId) ?? 0) !== fence.expectedUserEpoch
          ) {
            return;
          }
        }
        for (const key of keys) {
          if (fence?.expectedKeyEpochs) {
            const expected = fence.expectedKeyEpochs.get(key);
            if (expected !== undefined && (this.keyEpoch.get(key) ?? 0) !== expected) {
              continue;
            }
          }
          if (
            fence?.maxKeyEpoch !== undefined
            && (this.keyEpoch.get(key) ?? 0) > fence.maxKeyEpoch
          ) {
            continue;
          }
          store.delete(key);
        }
      });
      return true;
    } catch {
      // In-memory state is already updated; ignore IndexedDB cleanup failures.
      return false;
    }
  }

  private async flushEvictEpochs(
    factory: IDBFactory,
    generation: number,
    evictEpochs: ReadonlyMap<string, number>,
  ): Promise<void> {
    if (evictEpochs.size === 0 || generation !== this.generation) {
      return;
    }
    const stillPending = new Map<string, number>();
    for (const [key, expectedEpoch] of evictEpochs) {
      if ((this.keyEpoch.get(key) ?? 0) === expectedEpoch) {
        stillPending.set(key, expectedEpoch);
      }
    }
    if (stillPending.size === 0) {
      return;
    }
    const deleted = await this.deleteKeysFromIdb(factory, Array.from(stillPending.keys()), {
      generation,
      expectedKeyEpochs: stillPending,
    });
    if (!deleted) {
      for (const [key, expectedEpoch] of stillPending) {
        if (this.deletedAtEpoch.get(key) === expectedEpoch) {
          this.deletedAtEpoch.delete(key);
        }
      }
    }
  }

  private trimMapToBounds(
    entries: Map<string, LocalReportCacheEntry>,
    nowMs: number,
  ): string[] {
    const removedKeys: string[] = [];

    for (const [key, entry] of entries) {
      if (!hasSupportedSchemaVersion(entry) || this.isExpired(entry, nowMs)) {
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
    const key = buildEntryKey(normalizedUserId, reportId);
    const userEpochAtStart = this.userEpoch.get(normalizedUserId) ?? 0;
    const keyEpochAtStart = this.keyEpoch.get(key) ?? 0;
    await this.awaitPendingClear(normalizedUserId);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
      || (this.keyEpoch.get(key) ?? 0) !== keyEpochAtStart
      || this.isKeyTombstoned(key)
    ) {
      return null;
    }
    const factory = resolveIndexedDbFactory(this.idbFactory);
    let entry = this.memory.get(key);

    if (!entry && factory) {
      entry = await this.readOneFromIdb(factory, key) ?? undefined;
    }

    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
      || (this.keyEpoch.get(key) ?? 0) !== keyEpochAtStart
      || this.isKeyTombstoned(key)
      || !entry
    ) {
      return null;
    }

    const effectiveNowMs = this.now();
    if (!matchesIdentity(entry, normalizedUserId, reportId) || this.isExpired(entry, effectiveNowMs)) {
      const evictEpoch = this.markKeyDeleted(key);
      if (factory) {
        await this.deleteKeysFromIdb(factory, [key], {
          generation,
          userId: normalizedUserId,
          expectedUserEpoch: userEpochAtStart,
          expectedKeyEpochs: new Map([[key, evictEpoch]]),
        });
      }
      return null;
    }

    this.hydrateEntryIntoMemory(generation, key, entry, effectiveNowMs);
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
    const userEpochAtStart = this.userEpoch.get(normalizedUserId) ?? 0;
    await this.awaitPendingClear(normalizedUserId);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return 0;
    }
    const nowMs = this.now();
    const incoming: LocalReportCacheEntry[] = [];

    for (const report of reports) {
      if (report.status !== 'completed' || !report.id) {
        continue;
      }
      const cloned = structuredClone(report);
      incoming.push({
        schemaVersion: LOCAL_REPORT_CACHE_SCHEMA_VERSION,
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

    const claimedEpochs = new Map<string, number>();
    for (const entry of incoming) {
      const epoch = this.bumpKey(entry.key);
      claimedEpochs.set(entry.key, epoch);
      this.inFlightPuts.set(this.inFlightPutToken(generation, entry.key, epoch), {
        generation,
        key: entry.key,
        epoch,
        entry,
      });
      this.deletedAtEpoch.delete(entry.key);
      this.memory.set(entry.key, entry);
    }

    try {
      const memEvicted = this.trimMapToBounds(this.memory, nowMs);
      const memEvictEpochs = new Map<string, number>();
      for (const evictedKey of memEvicted) {
        memEvictEpochs.set(evictedKey, this.markKeyDeleted(evictedKey));
      }

      const factory = resolveIndexedDbFactory(this.idbFactory);
      if (!factory) {
        return incoming.length;
      }

      return await this.persistPutManyToIdb({
        factory,
        generation,
        normalizedUserId,
        userEpochAtStart,
        nowMs,
        incoming,
        claimedEpochs,
        memEvictEpochs,
      });
    } finally {
      for (const [key, epoch] of claimedEpochs) {
        this.inFlightPuts.delete(this.inFlightPutToken(generation, key, epoch));
      }
    }
  }

  private async persistPutManyToIdb(params: {
    factory: IDBFactory;
    generation: number;
    normalizedUserId: string;
    userEpochAtStart: number;
    nowMs: number;
    incoming: readonly LocalReportCacheEntry[];
    claimedEpochs: ReadonlyMap<string, number>;
    memEvictEpochs: ReadonlyMap<string, number>;
  }): Promise<number> {
    const {
      factory,
      generation,
      normalizedUserId,
      userEpochAtStart,
      nowMs,
      incoming,
      claimedEpochs,
      memEvictEpochs,
    } = params;

    const snapshotWriteEpoch = this.writeEpoch;
    const preReadKeyEpochs = new Map(this.keyEpoch);
    const persisted = await this.readAllFromIdb(factory);
    if (generation !== this.generation) {
      return 0;
    }
    if ((this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart) {
      await this.flushEvictEpochs(factory, generation, memEvictEpochs);
      return 0;
    }
    if (persisted === null) {
      await this.flushEvictEpochs(factory, generation, memEvictEpochs);
      return incoming.length;
    }

    const effectiveNowMs = Math.max(nowMs, this.now());
    const trimEvictEpochs = new Map<string, number>();
    for (const [key, expectedEvictEpoch] of memEvictEpochs) {
      if ((this.keyEpoch.get(key) ?? 0) === expectedEvictEpoch) {
        trimEvictEpochs.set(key, expectedEvictEpoch);
      }
    }

    const merged = new Map<string, LocalReportCacheEntry>();
    for (const existing of persisted) {
      if (
        claimedEpochs.has(existing.key)
        && this.keyEpoch.get(existing.key) === claimedEpochs.get(existing.key)
      ) {
        continue;
      }
      if (this.isKeyTombstoned(existing.key)) {
        trimEvictEpochs.set(existing.key, this.keyEpoch.get(existing.key) ?? 0);
        continue;
      }
      if ((this.keyEpoch.get(existing.key) ?? 0) === (preReadKeyEpochs.get(existing.key) ?? 0)) {
        merged.set(existing.key, existing);
      }
    }
    for (const [memKey, memEntry] of this.memory) {
      if (!claimedEpochs.has(memKey)) {
        merged.set(memKey, memEntry);
      }
    }
    for (const item of this.inFlightPuts.values()) {
      if (
        item.generation === generation
        && !claimedEpochs.has(item.key)
        && !this.isKeyTombstoned(item.key)
        && (this.keyEpoch.get(item.key) ?? 0) === item.epoch
      ) {
        merged.set(item.key, item.entry);
      }
    }
    const incomingKeys = new Set<string>();
    for (const entry of incoming) {
      if (this.keyEpoch.get(entry.key) !== claimedEpochs.get(entry.key)) {
        continue;
      }
      if (this.isExpired(entry, effectiveNowMs)) {
        trimEvictEpochs.set(entry.key, this.markKeyDeleted(entry.key));
        continue;
      }
      merged.set(entry.key, entry);
      incomingKeys.add(entry.key);
    }

    const removedKeys = this.trimMapToBounds(merged, effectiveNowMs);
    for (const key of removedKeys) {
      const currentEpoch = this.keyEpoch.get(key) ?? 0;
      const preReadEpoch = preReadKeyEpochs.get(key) ?? 0;
      if (currentEpoch <= snapshotWriteEpoch && currentEpoch === preReadEpoch) {
        trimEvictEpochs.set(key, this.markKeyDeleted(key));
      }
    }
    const survivingIncoming = Array.from(incomingKeys)
      .map((key) => merged.get(key))
      .filter((entry): entry is LocalReportCacheEntry => entry !== undefined);

    if (survivingIncoming.length > 0 || trimEvictEpochs.size > 0) {
      try {
        await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'putMany', (store) => {
          if (generation !== this.generation) {
            return;
          }
          const userEpochMatches = (this.userEpoch.get(normalizedUserId) ?? 0) === userEpochAtStart;
          const commitNowMs = Math.max(effectiveNowMs, this.now());
          if (userEpochMatches) {
            for (const entry of survivingIncoming) {
              if (this.keyEpoch.get(entry.key) !== claimedEpochs.get(entry.key)) {
                continue;
              }
              if (this.isExpired(entry, commitNowMs)) {
                this.markKeyDeleted(entry.key);
                store.delete(entry.key);
                continue;
              }
              store.put(entry);
            }
          }
          for (const [key, expectedEvictEpoch] of trimEvictEpochs) {
            if ((this.keyEpoch.get(key) ?? 0) === expectedEvictEpoch) {
              store.delete(key);
            }
          }
        });
      } catch {
        // Memory cache already holds bounded entries; fallback silently.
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

    const keys = reportIds
      .filter((reportId) => reportId.length > 0)
      .map((reportId) => buildEntryKey(normalizedUserId, reportId));
    if (keys.length === 0) {
      return;
    }

    const evictEpochs = new Map<string, number>();
    for (const key of keys) {
      evictEpochs.set(key, this.markKeyDeleted(key));
    }

    const generation = this.generation;
    const userEpochAtStart = this.userEpoch.get(normalizedUserId) ?? 0;
    await this.awaitPendingClear(normalizedUserId);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return;
    }

    const keysStillStale = keys.filter(
      (key) => this.keyEpoch.get(key) === evictEpochs.get(key),
    );
    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (factory && keysStillStale.length > 0) {
      await this.deleteKeysFromIdb(factory, keysStillStale, {
        generation,
        userId: normalizedUserId,
        expectedUserEpoch: userEpochAtStart,
        expectedKeyEpochs: evictEpochs,
      });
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

    const generation = this.generation;
    const userEpochAtStart = this.userEpoch.get(normalizedUserId) ?? 0;
    const summaryByKey = new Map<string, Report>();
    const keyEpochsAtStart = new Map<string, number>();
    for (const summary of summaries) {
      if (summary.id) {
        const key = buildEntryKey(normalizedUserId, summary.id);
        summaryByKey.set(key, summary);
        keyEpochsAtStart.set(key, this.keyEpoch.get(key) ?? 0);
      }
    }

    await this.awaitPendingClear(normalizedUserId);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return 0;
    }
    const nowMs = this.now();
    const staleEpochs = new Map<string, number>();

    for (const [key, summary] of summaryByKey) {
      if ((this.keyEpoch.get(key) ?? 0) !== (keyEpochsAtStart.get(key) ?? 0)) {
        continue;
      }
      const memEntry = this.memory.get(key);
      if (memEntry && !this.isEntryValidForSummary(memEntry, normalizedUserId, summary, nowMs)) {
        staleEpochs.set(key, this.markKeyDeleted(key));
      }
    }

    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (!factory) {
      return staleEpochs.size;
    }

    const inFlightBeforeRead = new Set<string>();
    for (const [key, startEpoch] of keyEpochsAtStart) {
      if (this.isKeyPutInFlight(generation, key, startEpoch)) {
        inFlightBeforeRead.add(key);
      }
    }

    const stored = await this.readAllFromIdb(factory);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return staleEpochs.size;
    }

    const effectiveNowMs = Math.max(nowMs, this.now());
    const idbOnlyStaleEpochs = new Map<string, number>();
    if (stored) {
      for (const entry of stored) {
        const summary = summaryByKey.get(entry.key);
        if (!summary || staleEpochs.has(entry.key)) {
          continue;
        }
        const currentEpoch = this.keyEpoch.get(entry.key) ?? 0;
        if (currentEpoch !== (keyEpochsAtStart.get(entry.key) ?? 0)) {
          continue;
        }
        if (this.isEntryValidForSummary(entry, normalizedUserId, summary, effectiveNowMs)) {
          continue;
        }
        const memEntry = this.memory.get(entry.key);
        const memEntryIsValid =
          memEntry !== undefined
          && this.isEntryValidForSummary(memEntry, normalizedUserId, summary, effectiveNowMs);
        if (!memEntryIsValid) {
          staleEpochs.set(entry.key, this.markKeyDeleted(entry.key));
        } else if (
          !inFlightBeforeRead.has(entry.key)
          && !this.isKeyPutInFlight(generation, entry.key, currentEpoch)
        ) {
          idbOnlyStaleEpochs.set(entry.key, currentEpoch);
        }
      }
    }
    for (const [key, summary] of summaryByKey) {
      if (staleEpochs.has(key) || (this.keyEpoch.get(key) ?? 0) !== (keyEpochsAtStart.get(key) ?? 0)) {
        continue;
      }
      const memEntry = this.memory.get(key);
      if (memEntry && !this.isEntryValidForSummary(memEntry, normalizedUserId, summary, effectiveNowMs)) {
        staleEpochs.set(key, this.markKeyDeleted(key));
      }
    }

    const allDeleteEpochs = new Map<string, number>([...staleEpochs, ...idbOnlyStaleEpochs]);
    if (allDeleteEpochs.size > 0) {
      await this.deleteKeysFromIdb(factory, Array.from(allDeleteEpochs.keys()), {
        generation,
        userId: normalizedUserId,
        expectedUserEpoch: userEpochAtStart,
        expectedKeyEpochs: allDeleteEpochs,
      });
    }

    return allDeleteEpochs.size;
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

    const userEpochAtStart = this.userEpoch.get(normalizedUserId) ?? 0;
    const keyEpochsAtStart = new Map<string, number>();
    for (const summary of summaries) {
      if (summary.id) {
        const key = buildEntryKey(normalizedUserId, summary.id);
        keyEpochsAtStart.set(key, this.keyEpoch.get(key) ?? 0);
      }
    }

    await this.awaitPendingClear(normalizedUserId);
    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return { hits, misses: [...summaries] };
    }
    const nowMs = this.now();
    const factory = resolveIndexedDbFactory(this.idbFactory);

    const needsIdbLookup = summaries.some(
      (summary) => !this.memory.has(buildEntryKey(normalizedUserId, summary.id)),
    );
    const inFlightBeforeRead = new Set<string>();
    const idbByKey = new Map<string, LocalReportCacheEntry>();
    if (factory && needsIdbLookup) {
      for (const [key, startEpoch] of keyEpochsAtStart) {
        if (this.isKeyPutInFlight(generation, key, startEpoch)) {
          inFlightBeforeRead.add(key);
        }
      }
      const stored = await this.readAllFromIdb(factory);
      if (stored) {
        for (const entry of stored) {
          if (entry.userId === normalizedUserId) {
            idbByKey.set(entry.key, entry);
          }
        }
      }
    }

    if (
      generation !== this.generation
      || (this.userEpoch.get(normalizedUserId) ?? 0) !== userEpochAtStart
    ) {
      return { hits, misses: [...summaries] };
    }
    const effectiveNowMs = Math.max(nowMs, this.now());
    const staleEpochs = new Map<string, number>();
    const idbOnlyStaleEpochs = new Map<string, number>();

    for (const summary of summaries) {
      const key = buildEntryKey(normalizedUserId, summary.id);
      const currentEpoch = this.keyEpoch.get(key) ?? 0;
      if (currentEpoch !== (keyEpochsAtStart.get(key) ?? 0) || this.isKeyTombstoned(key)) {
        misses.push(summary);
        continue;
      }
      const memEntry = this.memory.get(key);
      const idbEntry = idbByKey.get(key);
      const entry = memEntry ?? idbEntry;

      if (!entry) {
        misses.push(summary);
        continue;
      }

      if (!this.isEntryValidForSummary(entry, normalizedUserId, summary, effectiveNowMs)) {
        staleEpochs.set(key, this.markKeyDeleted(key));
        misses.push(summary);
        continue;
      }

      if (
        memEntry
        && idbEntry
        && !this.isEntryValidForSummary(idbEntry, normalizedUserId, summary, effectiveNowMs)
        && !inFlightBeforeRead.has(key)
        && !this.isKeyPutInFlight(generation, key, currentEpoch)
      ) {
        idbOnlyStaleEpochs.set(key, currentEpoch);
      }

      this.hydrateEntryIntoMemory(generation, key, entry, effectiveNowMs);
      if (options.includeContent && !entry.includeContent) {
        misses.push(summary);
        continue;
      }

      hits.set(summary.id, structuredClone(entry.report));
    }

    const allDeleteEpochs = new Map<string, number>([...staleEpochs, ...idbOnlyStaleEpochs]);
    if (factory && allDeleteEpochs.size > 0) {
      await this.deleteKeysFromIdb(factory, Array.from(allDeleteEpochs.keys()), {
        generation,
        userId: normalizedUserId,
        expectedUserEpoch: userEpochAtStart,
        expectedKeyEpochs: allDeleteEpochs,
      });
    }

    return { hits, misses };
  }

  async clearUser(userId: string | null | undefined): Promise<void> {
    const normalizedUserId = normalizeUserId(userId);
    if (!normalizedUserId) {
      return;
    }

    const clearUserEpoch = this.bumpUser(normalizedUserId);
    for (const [key, entry] of this.memory) {
      if (entry.userId === normalizedUserId) {
        this.memory.delete(key);
      }
    }

    const generation = this.generation;
    const previousUserClear = this.pendingUserClear.get(normalizedUserId) ?? null;
    const clearOp = (async () => {
      await this.awaitPendingClear();
      if (previousUserClear) {
        await previousUserClear;
      }
      if (generation !== this.generation) {
        return;
      }

      const factory = resolveIndexedDbFactory(this.idbFactory);
      if (!factory) {
        return;
      }

      const stored = await this.readAllFromIdb(factory);
      if (!stored || generation !== this.generation) {
        return;
      }
      const keysToDelete = stored
        .filter(
          (entry) =>
            entry.userId === normalizedUserId
            && (this.keyEpoch.get(entry.key) ?? 0) <= clearUserEpoch,
        )
        .map((entry) => entry.key);
      await this.deleteKeysFromIdb(factory, keysToDelete, {
        generation,
        maxKeyEpoch: clearUserEpoch,
      });
    })();

    this.pendingUserClear.set(normalizedUserId, clearOp);
    try {
      await clearOp;
    } finally {
      if (this.pendingUserClear.get(normalizedUserId) === clearOp) {
        this.pendingUserClear.delete(normalizedUserId);
      }
    }
  }

  async clearAll(): Promise<void> {
    this.generation += 1;
    const generation = this.generation;
    this.memory.clear();
    this.keyEpoch.clear();
    this.deletedAtEpoch.clear();
    this.userEpoch.clear();
    const factory = resolveIndexedDbFactory(this.idbFactory);
    if (!factory) {
      return;
    }

    const previousClear = this.pendingClear;
    const clearOp = (async () => {
      if (previousClear) {
        await previousClear;
      }
      if (generation !== this.generation) {
        return;
      }
      try {
        await writeIndexedDbStore(factory, REPLICA_STORE_CONFIG, 'clear', (store) => {
          if (generation !== this.generation) {
            return;
          }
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
