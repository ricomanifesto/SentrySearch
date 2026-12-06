/**
 * Explicit discriminated-union state machine for the report generation console.
 *
 * Keeps the form locked across both request submission and post-creation route
 * navigation so a resolved createReport call cannot re-enable controls before
 * the router finishes navigating to the created report.
 */

export type GenerateAnalysisType = 'comprehensive' | 'quick' | 'custom';

export type GenerateSubmissionPhase =
  | 'empty'
  | 'ready'
  | 'submitting'
  | 'redirecting'
  | 'failed';

export type GenerateSubmissionState =
  | {
      phase: 'empty';
      target: string;
      analysisType: GenerateAnalysisType;
      error: null;
      reportId: null;
    }
  | {
      phase: 'ready';
      target: string;
      analysisType: GenerateAnalysisType;
      error: null;
      reportId: null;
    }
  | {
      phase: 'submitting';
      target: string;
      analysisType: GenerateAnalysisType;
      error: null;
      reportId: null;
    }
  | {
      phase: 'redirecting';
      target: string;
      analysisType: GenerateAnalysisType;
      error: null;
      reportId: string;
    }
  | {
      phase: 'failed';
      target: string;
      analysisType: GenerateAnalysisType;
      error: unknown;
      reportId: null;
    };

export type GenerateSubmissionAction =
  | { type: 'EDIT_TARGET'; target: string }
  | { type: 'APPLY_SEED'; target: string }
  | { type: 'SUBMIT_START' }
  | { type: 'SUBMIT_SUCCEEDED'; reportId: string }
  | { type: 'SUBMIT_FAILED'; error: unknown };

export type GenerateSubmissionPresentation = {
  canSubmit: boolean;
  isLocked: boolean;
  submitLabel: string;
  statusHeading: string;
  error: unknown;
};

export function createGenerateSubmissionState(
  initialTarget: string = '',
  analysisType: GenerateAnalysisType = 'comprehensive',
): GenerateSubmissionState {
  const normalizedTarget = initialTarget.trim().slice(0, 255);
  if (normalizedTarget.length > 0) {
    return {
      phase: 'ready',
      target: normalizedTarget,
      analysisType,
      error: null,
      reportId: null,
    };
  }
  return {
    phase: 'empty',
    target: '',
    analysisType,
    error: null,
    reportId: null,
  };
}

export function isGenerateFormLocked(state: GenerateSubmissionState): boolean {
  return state.phase === 'submitting' || state.phase === 'redirecting';
}

export function canSubmitGenerateForm(state: GenerateSubmissionState): boolean {
  if (state.phase === 'submitting' || state.phase === 'redirecting') {
    return false;
  }
  return state.target.trim().length > 0;
}

export function getGenerateSubmitLabel(state: GenerateSubmissionState): string {
  return isGenerateFormLocked(state) ? 'Preparing research…' : 'Generate report';
}

export function getGenerateSubmissionPresentation(
  state: GenerateSubmissionState,
): GenerateSubmissionPresentation {
  const isLocked = isGenerateFormLocked(state);
  return {
    canSubmit: canSubmitGenerateForm(state),
    isLocked,
    submitLabel: getGenerateSubmitLabel(state),
    statusHeading: state.phase === 'redirecting'
      ? 'Opening the report'
      : 'Generating the report',
    error: state.phase === 'failed' ? state.error : null,
  };
}

export function generateSubmissionReducer(
  state: GenerateSubmissionState,
  action: GenerateSubmissionAction,
): GenerateSubmissionState {
  switch (action.type) {
    case 'EDIT_TARGET':
    case 'APPLY_SEED': {
      if (isGenerateFormLocked(state)) {
        return state;
      }
      const nextTarget = action.target;
      const hasTarget = nextTarget.trim().length > 0;
      if (
        state.target === nextTarget
        && state.phase === (hasTarget ? 'ready' : 'empty')
      ) {
        return state;
      }
      return {
        phase: hasTarget ? 'ready' : 'empty',
        target: nextTarget,
        analysisType: state.analysisType,
        error: null,
        reportId: null,
      };
    }

    case 'SUBMIT_START': {
      if (!canSubmitGenerateForm(state)) {
        return state;
      }
      return {
        phase: 'submitting',
        target: state.target,
        analysisType: state.analysisType,
        error: null,
        reportId: null,
      };
    }

    case 'SUBMIT_SUCCEEDED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        phase: 'redirecting',
        target: state.target,
        analysisType: state.analysisType,
        error: null,
        reportId: action.reportId,
      };
    }

    case 'SUBMIT_FAILED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        phase: 'failed',
        target: state.target,
        analysisType: state.analysisType,
        error: action.error,
        reportId: null,
      };
    }
  }
}
