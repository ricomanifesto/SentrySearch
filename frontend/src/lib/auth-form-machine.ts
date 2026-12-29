/**
 * Explicit discriminated-union state machine for auth + Turnstile submission forms.
 *
 * Prevents invalid state combinations (e.g. submitting && succeeded, stale errors
 * during submission, or unreset Turnstile tokens after server failures).
 */

export type AuthFormConfig = {
  requiresCaptcha: boolean;
};

export type AuthFormState =
  | {
      status: 'idle';
      requiresCaptcha: true;
      captchaToken: null;
      captchaResetKey: number;
      error: null;
    }
  | {
      status: 'ready';
      requiresCaptcha: boolean;
      captchaToken: string | null;
      captchaResetKey: number;
      error: null;
    }
  | {
      status: 'submitting';
      requiresCaptcha: boolean;
      captchaToken: string | null;
      captchaResetKey: number;
      error: null;
    }
  | {
      status: 'succeeded';
      requiresCaptcha: boolean;
      captchaToken: null;
      captchaResetKey: number;
      error: null;
    }
  | {
      status: 'failed';
      requiresCaptcha: boolean;
      captchaToken: string | null;
      captchaResetKey: number;
      error: string;
    };

export const DEFAULT_CAPTCHA_LOAD_ERROR =
  'The security check could not load. Check content blockers or reload the page.';

export type AuthFormAction =
  | { type: 'CAPTCHA_CHANGED'; token: string | null }
  | { type: 'CAPTCHA_ERROR'; error?: string }
  | { type: 'VALIDATION_FAILED'; error: string }
  | { type: 'SUBMIT_START' }
  | { type: 'SUBMIT_SUCCEEDED' }
  | { type: 'SUBMIT_FAILED'; error: string }
  | { type: 'CLEAR_ERROR' };

export type ResetPasswordAccessState = 'checking' | 'unavailable' | 'ready';

const RECOVERY_LINK_KEYS = ['code', 'access_token', 'error', 'error_code', 'error_description'];

/**
 * Whether the page address still carries a recovery link once the session has settled.
 * The auth client removes a link it could use, so one that is left has expired, was used
 * before, or was requested in another browser. Any session then belongs to an earlier
 * sign-in, which may be a different account.
 */
export function hasUnusedRecoveryLink(address: string): boolean {
  const { searchParams, hash } = new URL(address);
  const fragment = new URLSearchParams(hash.slice(1));
  return RECOVERY_LINK_KEYS.some((key) => searchParams.has(key) || fragment.has(key));
}

export function resolveResetPasswordAccessState(
  authLoading: boolean,
  hasUser: boolean,
  linkUnused: boolean,
): ResetPasswordAccessState {
  if (authLoading) return 'checking';
  return hasUser && !linkUnused ? 'ready' : 'unavailable';
}

export function createAuthFormState(config: AuthFormConfig): AuthFormState {
  if (config.requiresCaptcha) {
    return {
      status: 'idle',
      requiresCaptcha: true,
      captchaToken: null,
      captchaResetKey: 0,
      error: null,
    };
  }
  return {
    status: 'ready',
    requiresCaptcha: false,
    captchaToken: null,
    captchaResetKey: 0,
    error: null,
  };
}

export function canSubmitAuthForm(state: AuthFormState): boolean {
  if (state.status === 'submitting' || state.status === 'succeeded') {
    return false;
  }
  if (state.requiresCaptcha && !state.captchaToken) {
    return false;
  }
  return true;
}

export function authFormReducer(
  state: AuthFormState,
  action: AuthFormAction,
): AuthFormState {
  switch (action.type) {
    case 'CAPTCHA_CHANGED': {
      if (!state.requiresCaptcha || state.status === 'submitting' || state.status === 'succeeded') {
        return state;
      }
      const nextToken = action.token && action.token.length > 0 ? action.token : null;
      if (state.status === 'failed') {
        if (state.captchaToken === nextToken) return state;
        return {
          ...state,
          captchaToken: nextToken,
        };
      }
      if (nextToken) {
        if (state.status === 'ready' && state.captchaToken === nextToken) return state;
        return {
          status: 'ready',
          requiresCaptcha: true,
          captchaToken: nextToken,
          captchaResetKey: state.captchaResetKey,
          error: null,
        };
      }
      if (state.status === 'idle') return state;
      return {
        status: 'idle',
        requiresCaptcha: true,
        captchaToken: null,
        captchaResetKey: state.captchaResetKey,
        error: null,
      };
    }

    case 'CAPTCHA_ERROR': {
      if (!state.requiresCaptcha || state.status === 'submitting' || state.status === 'succeeded') {
        return state;
      }
      return {
        status: 'failed',
        requiresCaptcha: true,
        captchaToken: null,
        captchaResetKey: state.captchaResetKey,
        error: action.error ?? DEFAULT_CAPTCHA_LOAD_ERROR,
      };
    }

    case 'VALIDATION_FAILED': {
      if (state.status === 'submitting' || state.status === 'succeeded') {
        return state;
      }
      return {
        status: 'failed',
        requiresCaptcha: state.requiresCaptcha,
        captchaToken: state.captchaToken,
        captchaResetKey: state.captchaResetKey,
        error: action.error,
      };
    }

    case 'SUBMIT_START': {
      if (!canSubmitAuthForm(state)) {
        return state;
      }
      return {
        status: 'submitting',
        requiresCaptcha: state.requiresCaptcha,
        captchaToken: state.captchaToken,
        captchaResetKey: state.captchaResetKey,
        error: null,
      };
    }

    case 'SUBMIT_SUCCEEDED': {
      if (state.status !== 'submitting') {
        return state;
      }
      return {
        status: 'succeeded',
        requiresCaptcha: state.requiresCaptcha,
        captchaToken: null,
        captchaResetKey: state.requiresCaptcha
          ? state.captchaResetKey + 1
          : state.captchaResetKey,
        error: null,
      };
    }

    case 'SUBMIT_FAILED': {
      if (state.status !== 'submitting') {
        return state;
      }
      return {
        status: 'failed',
        requiresCaptcha: state.requiresCaptcha,
        captchaToken: null,
        captchaResetKey: state.requiresCaptcha
          ? state.captchaResetKey + 1
          : state.captchaResetKey,
        error: action.error,
      };
    }

    case 'CLEAR_ERROR': {
      if (state.status !== 'failed') {
        return state;
      }
      if (state.requiresCaptcha && !state.captchaToken) {
        return {
          status: 'idle',
          requiresCaptcha: true,
          captchaToken: null,
          captchaResetKey: state.captchaResetKey,
          error: null,
        };
      }
      return {
        status: 'ready',
        requiresCaptcha: state.requiresCaptcha,
        captchaToken: state.captchaToken,
        captchaResetKey: state.captchaResetKey,
        error: null,
      };
    }
  }
}
