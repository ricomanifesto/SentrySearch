/**
 * Canonical frontend schema-version constants.
 *
 * Integer envelope versions mirror `src/domain/versioning.py`.
 * Persisted JSONB wire-compatibility versions remain stringified (`'1'`, `'5'`)
 * to preserve compatibility with stored PostgreSQL report records and API payloads.
 */

export const GENERATION_FAILURE_SCHEMA_VERSION = 1 as const;
export const EVALUATION_SCHEMA_VERSION = 2 as const;
export const SOURCE_LEADS_SCHEMA_VERSION = 1 as const;

/** Persisted JSONB string wire-compatibility version for evidence admissibility records. */
export const EVIDENCE_ADMISSIBILITY_WIRE_VERSION = '1' as const;

/** Persisted JSONB string wire-compatibility version for current claim attribution records. */
export const CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION = '5' as const;
