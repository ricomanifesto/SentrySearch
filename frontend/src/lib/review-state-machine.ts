/**
 * Explicit discriminated-union state machines for report operational readiness
 * (ReviewStatusBanner) and analyst judgment submission (AnalystDispositionPanel).
 */

import type {
  AnalystDisposition,
  ReviewStatus,
  StoredAnalystDisposition,
} from './api-contracts';
import {
  getAnalystDispositionClasses,
  getAnalystDispositionLabel,
} from './analyst-disposition';
import {
  getReviewStatusClasses,
  getReviewStatusDescription,
  getReviewStatusLabel,
} from './report-status';

// ---------------------------------------------------------------------------
// Operational Readiness Banner Machine
// ---------------------------------------------------------------------------

export type ReviewBannerInput = {
  status: ReviewStatus;
  evaluationErrorCode?: string | null;
  analystDisposition?: AnalystDisposition;
  acceptanceEligible?: boolean;
  retryPending?: boolean;
  retryDisabled?: boolean;
  retryError?: boolean;
};

type ReviewBannerBase = {
  tone: string;
  label: string;
  labelClasses: string;
  description: string;
};

export type ReviewBannerState =
  | (ReviewBannerBase & {
      kind: 'generating';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: false;
    })
  | (ReviewBannerBase & {
      kind: 'generation_failed';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: false;
    })
  | (ReviewBannerBase & {
      kind: 'evaluation_pending';
      isLiveStatus: true;
      canRetryEvaluation: false;
      showAttentionDetails: false;
    })
  | (ReviewBannerBase & {
      kind: 'evaluation_failed';
      isLiveStatus: false;
      canRetryEvaluation: true;
      retryButtonDisabled: boolean;
      retryButtonLabel: string;
      showRetryError: boolean;
      showAttentionDetails: false;
    })
  | (ReviewBannerBase & {
      kind: 'accepted';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: boolean;
    })
  | (ReviewBannerBase & {
      kind: 'needs_revision';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: boolean;
    })
  | (ReviewBannerBase & {
      kind: 'rejected';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: boolean;
    })
  | (ReviewBannerBase & {
      kind: 'needs_attention';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: true;
    })
  | (ReviewBannerBase & {
      kind: 'reviewable';
      isLiveStatus: false;
      canRetryEvaluation: false;
      showAttentionDetails: false;
    });

const TONE_SUCCESS = 'border-[var(--border-success)] bg-[var(--bg-success)]';
const TONE_WARNING = 'border-[var(--border-warning)] bg-[var(--bg-warning)]';
const TONE_DANGER = 'border-[var(--border-danger)] bg-[var(--bg-danger)]';
const TONE_ACCENT = 'border-[var(--accent)] bg-[var(--bg-accent)]';

function evaluationFailureDescription(code?: string | null): string {
  if (code === 'evaluator_budget_exhausted') {
    return 'The evaluation provider reached its spending limit. Retry after the limit resets or an administrator raises it. Evaluation uses the saved evidence without repeating research.';
  }
  if (code === 'evaluator_access_denied') {
    return 'The evaluation provider denied access. Retry after access is restored. Evaluation uses the saved evidence without repeating research.';
  }
  return getReviewStatusDescription('needs_evaluation');
}

export function resolveReviewBannerState({
  status,
  evaluationErrorCode,
  analystDisposition = 'unreviewed',
  acceptanceEligible = false,
  retryPending = false,
  retryDisabled = false,
  retryError = false,
}: ReviewBannerInput): ReviewBannerState {
  switch (status) {
    case 'generating':
      return {
        kind: 'generating',
        tone: TONE_ACCENT,
        label: getReviewStatusLabel(status),
        labelClasses: getReviewStatusClasses(status),
        description: getReviewStatusDescription(status),
        isLiveStatus: false,
        canRetryEvaluation: false,
        showAttentionDetails: false,
      };

    case 'generation_failed':
      return {
        kind: 'generation_failed',
        tone: TONE_DANGER,
        label: getReviewStatusLabel(status),
        labelClasses: getReviewStatusClasses(status),
        description: getReviewStatusDescription(status),
        isLiveStatus: false,
        canRetryEvaluation: false,
        showAttentionDetails: false,
      };

    case 'evaluation_pending':
      return {
        kind: 'evaluation_pending',
        tone: TONE_ACCENT,
        label: getReviewStatusLabel(status),
        labelClasses: getReviewStatusClasses(status),
        description: getReviewStatusDescription(status),
        isLiveStatus: true,
        canRetryEvaluation: false,
        showAttentionDetails: false,
      };

    case 'needs_evaluation':
      return {
        kind: 'evaluation_failed',
        tone: TONE_WARNING,
        label: getReviewStatusLabel(status),
        labelClasses: getReviewStatusClasses(status),
        description: evaluationFailureDescription(evaluationErrorCode),
        isLiveStatus: false,
        canRetryEvaluation: true,
        retryButtonDisabled: retryDisabled || retryPending,
        retryButtonLabel: retryPending ? 'Starting evaluation…' : 'Retry evaluation',
        showRetryError: retryError,
        showAttentionDetails: false,
      };

    case 'reviewable':
    case 'needs_attention': {
      const showAttentionDetails = status === 'needs_attention';

      if (analystDisposition === 'accepted' && acceptanceEligible) {
        return {
          kind: 'accepted',
          tone: TONE_SUCCESS,
          label: getAnalystDispositionLabel('accepted'),
          labelClasses: getAnalystDispositionClasses('accepted'),
          description: 'An analyst accepted this evaluation vintage for reuse.',
          isLiveStatus: false,
          canRetryEvaluation: false,
          showAttentionDetails,
        };
      }

      if (analystDisposition === 'needs_revision') {
        return {
          kind: 'needs_revision',
          tone: TONE_WARNING,
          label: getAnalystDispositionLabel('needs_revision'),
          labelClasses: getAnalystDispositionClasses('needs_revision'),
          description: 'An analyst kept this evaluation vintage in unresolved work.',
          isLiveStatus: false,
          canRetryEvaluation: false,
          showAttentionDetails,
        };
      }

      if (analystDisposition === 'rejected') {
        return {
          kind: 'rejected',
          tone: TONE_DANGER,
          label: getAnalystDispositionLabel('rejected'),
          labelClasses: getAnalystDispositionClasses('rejected'),
          description: 'An analyst marked this evaluation vintage unsuitable for operational use.',
          isLiveStatus: false,
          canRetryEvaluation: false,
          showAttentionDetails,
        };
      }

      if (status === 'needs_attention') {
        return {
          kind: 'needs_attention',
          tone: TONE_WARNING,
          label: getReviewStatusLabel('needs_attention'),
          labelClasses: getReviewStatusClasses('needs_attention'),
          description: getReviewStatusDescription('needs_attention'),
          isLiveStatus: false,
          canRetryEvaluation: false,
          showAttentionDetails: true,
        };
      }

      return {
        kind: 'reviewable',
        tone: TONE_SUCCESS,
        label: getReviewStatusLabel('reviewable'),
        labelClasses: getReviewStatusClasses('reviewable'),
        description: getReviewStatusDescription('reviewable'),
        isLiveStatus: false,
        canRetryEvaluation: false,
        showAttentionDetails: false,
      };
    }
  }
}

// ---------------------------------------------------------------------------
// Analyst Judgment Form & Submission Gate Machine
// ---------------------------------------------------------------------------

export type AnalystJudgmentFormState = {
  selected: StoredAnalystDisposition | '';
  note: string;
};

export type AnalystJudgmentFormAction =
  | { type: 'SELECT_DISPOSITION'; disposition: StoredAnalystDisposition; acceptanceBlocked: boolean }
  | { type: 'SET_NOTE'; note: string }
  | { type: 'RESET'; initialDisposition: StoredAnalystDisposition | '' };

export type AnalystJudgmentContext = {
  eligibleForJudgment: boolean;
  eligibleForAcceptance: boolean;
  conflictCount: number;
  currentDisposition?: StoredAnalystDisposition | null;
  disabled?: boolean;
  pending?: boolean;
};

export type AnalystJudgmentGate =
  | { status: 'ineligible' }
  | {
      status: 'submitting';
      selected: StoredAnalystDisposition | '';
      conflictNoteRequired: boolean;
      acceptanceBlocked: boolean;
    }
  | {
      status: 'disabled';
      selected: StoredAnalystDisposition | '';
      conflictNoteRequired: boolean;
      acceptanceBlocked: boolean;
    }
  | {
      status: 'unselected';
      conflictNoteRequired: false;
      acceptanceBlocked: boolean;
    }
  | {
      status: 'acceptance_blocked';
      selected: 'accepted';
      conflictNoteRequired: boolean;
      acceptanceBlocked: true;
    }
  | {
      status: 'note_required';
      selected: 'accepted';
      conflictCount: number;
      conflictNoteRequired: true;
      acceptanceBlocked: false;
    }
  | {
      status: 'unchanged';
      selected: StoredAnalystDisposition;
      conflictNoteRequired: boolean;
      acceptanceBlocked: boolean;
    }
  | {
      status: 'ready';
      selected: StoredAnalystDisposition;
      note: string;
      conflictNoteRequired: boolean;
      acceptanceBlocked: boolean;
    };

export function createJudgmentFormState(
  initialDisposition: StoredAnalystDisposition | '',
): AnalystJudgmentFormState {
  return {
    selected: initialDisposition,
    note: '',
  };
}

export function judgmentFormReducer(
  state: AnalystJudgmentFormState,
  action: AnalystJudgmentFormAction,
): AnalystJudgmentFormState {
  switch (action.type) {
    case 'SELECT_DISPOSITION':
      if (action.disposition === 'accepted' && action.acceptanceBlocked) {
        return state;
      }
      if (state.selected === action.disposition) {
        return state;
      }
      return { ...state, selected: action.disposition };

    case 'SET_NOTE':
      if (state.note === action.note) {
        return state;
      }
      return { ...state, note: action.note };

    case 'RESET':
      return createJudgmentFormState(action.initialDisposition);
  }
}

export function deriveJudgmentSubmissionGate(
  form: AnalystJudgmentFormState,
  context: AnalystJudgmentContext,
): AnalystJudgmentGate {
  if (!context.eligibleForJudgment) {
    return { status: 'ineligible' };
  }

  const acceptanceBlocked = !context.eligibleForAcceptance;
  const conflictNoteRequired = form.selected === 'accepted' && context.conflictCount > 0;

  if (context.pending) {
    return {
      status: 'submitting',
      selected: form.selected,
      conflictNoteRequired,
      acceptanceBlocked,
    };
  }

  if (context.disabled) {
    return {
      status: 'disabled',
      selected: form.selected,
      conflictNoteRequired,
      acceptanceBlocked,
    };
  }

  if (!form.selected) {
    return {
      status: 'unselected',
      conflictNoteRequired: false,
      acceptanceBlocked,
    };
  }

  if (form.selected === 'accepted' && acceptanceBlocked) {
    return {
      status: 'acceptance_blocked',
      selected: 'accepted',
      conflictNoteRequired,
      acceptanceBlocked: true,
    };
  }

  if (form.selected === 'accepted' && context.conflictCount > 0 && form.note.trim().length === 0) {
    return {
      status: 'note_required',
      selected: 'accepted',
      conflictCount: context.conflictCount,
      conflictNoteRequired: true,
      acceptanceBlocked: false,
    };
  }

  if (
    context.currentDisposition
    && form.selected === context.currentDisposition
    && form.note.trim().length === 0
  ) {
    return {
      status: 'unchanged',
      selected: form.selected,
      conflictNoteRequired,
      acceptanceBlocked,
    };
  }

  return {
    status: 'ready',
    selected: form.selected,
    note: form.note,
    conflictNoteRequired,
    acceptanceBlocked,
  };
}
