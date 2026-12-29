/** Tracks a judgment that was sent but never answered, so that trying it again cannot add a duplicate. */

import { generateDispositionIdempotencyKey, getHttpErrorStatus } from './api';
import type { AnalystDispositionEvent, StoredAnalystDisposition } from './api-contracts';

type Judgment = {
  evaluationAttempt: number;
  disposition: StoredAnalystDisposition;
  note: string;
};

export type JudgmentAttempt = Judgment & { idempotencyKey: string };

export type UnconfirmedJudgment = JudgmentAttempt & {
  /** The ID the server gives this judgment if it was saved. Null when the browser cannot work it out. */
  eventId: string | null;
};

/** Reuses the key only for the unconfirmed judgment itself. Anything else is a new judgment. */
export function prepareJudgmentAttempt(
  { evaluationAttempt, disposition, note }: Judgment,
  unconfirmed: UnconfirmedJudgment | null,
): JudgmentAttempt {
  const judgment = { evaluationAttempt, disposition, note: note.trim() };
  const isSame = unconfirmed?.evaluationAttempt === judgment.evaluationAttempt
    && unconfirmed.disposition === judgment.disposition
    && unconfirmed.note === judgment.note;
  return {
    ...judgment,
    idempotencyKey: isSame ? unconfirmed.idempotencyKey : generateDispositionIdempotencyKey(),
  };
}

/**
 * The API saves nothing when it answers 4xx. A 5xx can follow a save, and a 408 can come from a
 * proxy in front of the API, so neither settles it.
 */
export function isJudgmentRefusal(error: unknown): boolean {
  const status = getHttpErrorStatus(error);
  return status !== null && status >= 400 && status < 500 && status !== 408;
}

export function isJudgmentSaved(
  { eventId }: UnconfirmedJudgment,
  history: readonly AnalystDispositionEvent[],
): boolean {
  return eventId !== null && history.some((event) => event.id === eventId);
}

const EVENT_NAMESPACE = '7f3e2c1a4b8d59e09a1c6d2f8e0b5c4a';

/** Mirrors derive_idempotent_disposition_id in src/domain/report_idempotency.py (a version 5 UUID). */
export async function deriveJudgmentEventId(
  reportId: string,
  reviewerId: string,
  idempotencyKey: string,
): Promise<string | null> {
  // Browsers offer this only on secure pages.
  if (!globalThis.crypto?.subtle) return null;
  const namespace = Uint8Array.from(EVENT_NAMESPACE.match(/../g)!, (byte) => parseInt(byte, 16));
  const name = new TextEncoder().encode(`${reportId}\0${reviewerId}\0${idempotencyKey}`);
  const digest = await crypto.subtle.digest('SHA-1', new Uint8Array([...namespace, ...name]));
  const bytes = new Uint8Array(digest, 0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
}
