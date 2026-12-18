import axios from 'axios';
import { classifyRequestFailure, isAuthSessionAbortError } from './api';

export class UnverifiedLegacySubmissionError extends Error {
  constructor(
    message = 'Keyed report recovery is not available on the current server deployment. Check saved reports before starting another run.',
  ) {
    super(message);
    this.name = 'UnverifiedLegacySubmissionError';
  }
}

export class UncertainSubmissionError extends Error {
  readonly code: string;

  constructor(code = 'UNKNOWN') {
    const cleanCode = code.trim() || 'UNKNOWN';
    super(
      `The research service may already have accepted this submission before the reply was interrupted (${cleanCode}). Check saved reports first; submitting the same target again checks for an existing report before starting a new run.`,
    );
    this.name = 'UncertainSubmissionError';
    this.code = cleanCode;
  }
}

export function getGenerationErrorMessage(error: unknown): string {
  if (error instanceof UnverifiedLegacySubmissionError || error instanceof UncertainSubmissionError) {
    return error.message;
  }

  if (isAuthSessionAbortError(error)) {
    return 'Your account session changed while starting the report. Sign in again if needed and try again.';
  }

  const failureKind = classifyRequestFailure(error);
  if (failureKind === 'canceled') {
    return 'The request was interrupted before the research service replied. Check saved reports or submit the same target to resume without creating a duplicate.';
  }

  if (!axios.isAxiosError(error)) {
    return 'The report could not be started. Try again, or return to saved reports while the service recovers.';
  }

  if (error.response?.status === 409) {
    return 'This submission key was already used for a different target or seed. Review the target and try again to start a new run.';
  }

  if (error.response?.status === 422) {
    return 'Check the target name, remove unsupported characters, and try again.';
  }

  if (error.response?.status === 429) {
    return 'Your report creation limit has been reached. Review saved reports while current work finishes, then try again later.';
  }

  if (error.code === 'ECONNABORTED') {
    return 'The research service did not respond in time. The first run can take longer while the service wakes; try again in a moment.';
  }

  if (error.response && error.response.status >= 500) {
    return 'The research service is unavailable or still waking. Your target was not the cause; try again shortly.';
  }

  if (error.request && !error.response) {
    return 'SentrySearch could not reach the research service. Check your connection and try again.';
  }

  return 'The report could not be started. Try again, or return to saved reports while the service recovers.';
}
