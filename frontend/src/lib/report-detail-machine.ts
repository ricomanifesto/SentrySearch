/**
 * Explicit discriminated-union state machines for the report detail route:
 * 1. ReportDetailViewState: loading | unavailable | generating | failed | completed
 * 2. DeleteDialogState: closed | confirming | deleting | failed
 */

import type { GenerationStage, ReportDetail } from './api-contracts';

export type ReportDetailViewInput = {
  isLoading: boolean;
  error: unknown;
  report: ReportDetail | undefined;
};

export type ReportDetailViewState =
  | { kind: 'loading' }
  | { kind: 'unavailable' }
  | { kind: 'generating'; report: ReportDetail; stage: GenerationStage; pollError: boolean }
  | { kind: 'failed'; report: ReportDetail; pollError: boolean }
  | { kind: 'completed'; report: ReportDetail; pollError: boolean };

export function resolveReportDetailViewState(
  input: ReportDetailViewInput,
): ReportDetailViewState {
  if (input.isLoading) {
    return { kind: 'loading' };
  }
  if (!input.report) {
    return { kind: 'unavailable' };
  }
  const pollError = Boolean(input.error);
  if (input.report.status === 'generating') {
    return {
      kind: 'generating',
      report: input.report,
      stage: input.report.generation_stage ?? 'queued',
      pollError,
    };
  }
  if (input.report.status === 'failed') {
    return { kind: 'failed', report: input.report, pollError };
  }
  return { kind: 'completed', report: input.report, pollError };
}

export const DEFAULT_DELETE_REPORT_ERROR =
  'The report could not be deleted. The saved record is still available.';

export type DeleteDialogState =
  | { status: 'closed' }
  | { status: 'confirming'; error: null }
  | { status: 'deleting'; error: null }
  | { status: 'failed'; error: string };

export type DeleteDialogAction =
  | { type: 'OPEN'; isFixtureRecord: boolean }
  | { type: 'CLOSE' }
  | { type: 'CONFIRM_START' }
  | { type: 'CONFIRM_SUCCEEDED' }
  | { type: 'CONFIRM_FAILED'; error?: string };

export function createDeleteDialogState(): DeleteDialogState {
  return { status: 'closed' };
}

export function deleteDialogReducer(
  state: DeleteDialogState,
  action: DeleteDialogAction,
): DeleteDialogState {
  switch (action.type) {
    case 'OPEN':
      if (action.isFixtureRecord || state.status !== 'closed') {
        return state;
      }
      return { status: 'confirming', error: null };

    case 'CLOSE':
      if (state.status === 'closed' || state.status === 'deleting') {
        return state;
      }
      return { status: 'closed' };

    case 'CONFIRM_START':
      if (state.status !== 'confirming' && state.status !== 'failed') {
        return state;
      }
      return { status: 'deleting', error: null };

    case 'CONFIRM_SUCCEEDED':
      if (state.status !== 'deleting') {
        return state;
      }
      return { status: 'closed' };

    case 'CONFIRM_FAILED':
      if (state.status !== 'deleting') {
        return state;
      }
      return {
        status: 'failed',
        error: action.error ?? DEFAULT_DELETE_REPORT_ERROR,
      };
  }
}
